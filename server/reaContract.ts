/**
 * Unified Jedi-REA contract layer (inspired by morluto/rea v7.1.0, commit 92fcf89).
 *
 * Combines:
 *  - Jedi's E0-E4 evidence hierarchy and honest limitations
 *  - REA's standardized 23-code error contract with retry_class & recovery hints
 *  - REA's centralized limit inventory (single source of truth)
 *  - REA's uniform envelope (evidence / recoveredGraph / limitations / unknowns)
 */

export const JEDI_REA_SCHEMA_VERSION = 'jedi-rea/1.0' as const;

export type EvidenceLevel = 'E0' | 'E1' | 'E2' | 'E3' | 'E4';

export type TargetPlatform = 'linux' | 'windows' | 'android' | 'source' | 'unknown';

export type ReaErrorCode =
  | 'invalid_request'
  | 'access_denied'
  | 'artifact_changed'
  | 'unreadable_output'
  | 'capability_unavailable'
  | 'unsupported_target'
  | 'provider_unavailable'
  | 'provider_timeout'
  | 'resource_constraint'
  | 'cancelled'
  | 'artifact_integrity_mismatch'
  | 'artifact_operation_failed'
  | 'evidence_integrity_mismatch'
  | 'partial'
  | 'target_integrity_mismatch'
  | 'input_conflict'
  | 'host_io_failed'
  | 'process_capture_failed'
  | 'cleanup_incomplete'
  | 'revision_conflict'
  | 'configuration_invalid'
  | 'target_unavailable'
  | 'execution_failure';

export type ReaErrorCategory =
  | 'invalid_input'
  | 'unsupported_provider'
  | 'unsupported_target'
  | 'integrity_mismatch'
  | 'partial'
  | 'cancelled'
  | 'timeout'
  | 'resource_constraint'
  | 'unavailable'
  | 'execution_failure';

export type ReaRetryClass = 'same_call' | 'change_first' | 'never' | 'unknown_outcome';

export type ReaRecoveryAction =
  | { kind: 'inspect_input_contract'; operation: string }
  | { kind: 'inspect_timeout_state'; operation: string; timeout_ms: number }
  | { kind: 'retry_cleanup'; operation: string }
  | { kind: 'page_retained_evidence'; evidence_id: string; view_kind: string; next_offset: number };

export interface ReaErrorContract {
  code: ReaErrorCode;
  category: ReaErrorCategory;
  message: string;
  retryable: boolean;
  retry_class: ReaRetryClass;
  remediation: { action: string };
  recovery?: ReaRecoveryAction;
  details?: Record<string, unknown>;
}

export interface ReaEvidenceItem {
  evidenceId: string;
  level: EvidenceLevel;
  kind:
    | 'static_parse'
    | 'decompile'
    | 'runtime_trace'
    | 'crash_repro'
    | 'signature_verify'
    | 'risk_indicator'
    | 'boundary_link';
  summary: string;
  excerptHash?: string;
  reproducible: boolean;
}

export interface ReaLimitationItem {
  id: string;
  severity: 'partiel' | 'degrade' | 'bloque';
  whatWasDone: string;
  whatCouldNotBeDone: string;
  reason: string;
}

export interface ReaNextStep {
  tool: string;
  target: string;
  reason: string;
}

export interface ReaEnvelope<TData = unknown> {
  schemaVersion: typeof JEDI_REA_SCHEMA_VERSION;
  tool: string;
  platform: TargetPlatform;
  target: {
    path?: string;
    sha256?: string;
    format: string;
    sizeBytes: number;
  };
  evidence: ReaEvidenceItem[];
  recoveredGraph?: {
    nodesCount: number;
    edgesCount: number;
    summary: string;
  };
  limitations: ReaLimitationItem[];
  unknowns: string[];
  nextRecommendedSteps: ReaNextStep[];
  /** Present when the full payload was retained for paging via jedi_inspect_analysis_view. */
  retainedEvidenceId?: string;
  data: TData;
}

export interface LimitInventoryEntry {
  key: string;
  envVar: string | null;
  defaultValue: number;
  min: number;
  max: number;
  unit: 'bytes' | 'ms' | 'count' | 'mb';
  scope: string;
  source: string;
}

/**
 * Single source of truth for active caps/budgets (aligned with morluto/rea's limit inventory).
 */
export const JEDI_LIMIT_INVENTORY: readonly LimitInventoryEntry[] = [
  {
    key: 'delivery.mcp_max_output_bytes',
    envVar: 'JEDI_MCP_MAX_OUTPUT_BYTES',
    defaultValue: 49_152,
    min: 4_096,
    max: 10_485_760,
    unit: 'bytes',
    scope: 'per MCP response',
    source: 'mcp/security.ts',
  },
  {
    key: 'delivery.max_artifact_mb',
    envVar: 'JEDI_MAX_ARTIFACT_MB',
    defaultValue: 1024,
    min: 1,
    max: 4096,
    unit: 'mb',
    scope: 'per binary artifact',
    source: 'server/securityPolicy.ts',
  },
  {
    key: 'retention.max_store_bytes',
    envVar: 'JEDI_RETAINED_EVIDENCE_BYTES',
    defaultValue: 64 * 1024 * 1024,
    min: 1024 * 1024,
    max: 1024 * 1024 * 1024,
    unit: 'bytes',
    scope: 'per MCP session retained views',
    source: 'server/evidenceViewStore.ts',
  },
  {
    key: 'retention.max_entries',
    envVar: 'JEDI_RETAINED_EVIDENCE_ENTRIES',
    defaultValue: 64,
    min: 4,
    max: 512,
    unit: 'count',
    scope: 'per MCP session retained views',
    source: 'server/evidenceViewStore.ts',
  },
  {
    key: 'analysis.dotnet_max_file_bytes',
    envVar: null,
    defaultValue: 128 * 1024 * 1024,
    min: 1024,
    max: 512 * 1024 * 1024,
    unit: 'bytes',
    scope: 'per .NET assembly static parse',
    source: 'src/utils/dotnetInspector.ts',
  },
  {
    key: 'analysis.dotnet_max_table_rows',
    envVar: null,
    defaultValue: 20_000,
    min: 100,
    max: 200_000,
    unit: 'count',
    scope: 'per ECMA-335 metadata table',
    source: 'src/utils/dotnetInspector.ts',
  },
  {
    key: 'analysis.android_max_file_bytes',
    envVar: null,
    defaultValue: 256 * 1024 * 1024,
    min: 1024,
    max: 1024 * 1024 * 1024,
    unit: 'bytes',
    scope: 'per APK/AAB static parse',
    source: 'src/utils/androidInspector.ts',
  },
  {
    key: 'analysis.android_max_zip_entries',
    envVar: null,
    defaultValue: 50_000,
    min: 100,
    max: 250_000,
    unit: 'count',
    scope: 'per APK/AAB archive inventory',
    source: 'src/utils/androidInspector.ts',
  },
  {
    key: 'analysis.pe_max_imports',
    envVar: null,
    defaultValue: 8_192,
    min: 64,
    max: 65_536,
    unit: 'count',
    scope: 'per PE import table',
    source: 'src/utils/peDeepInspector.ts',
  },
  {
    key: 'provider.ghidra_timeout_ms',
    envVar: 'JEDI_GHIDRA_TIMEOUT_MS',
    defaultValue: 600_000,
    min: 10_000,
    max: 1_800_000,
    unit: 'ms',
    scope: 'per Ghidra headless run',
    source: 'server/ghidraRunner.ts',
  },
  {
    key: 'provider.objdump_timeout_ms',
    envVar: 'JEDI_OBJDUMP_TIMEOUT_MS',
    defaultValue: 120_000,
    min: 5_000,
    max: 600_000,
    unit: 'ms',
    scope: 'per objdump fallback run',
    source: 'server/binaryAnalyzer.ts',
  },
  {
    key: 'provider.wine_timeout_ms',
    envVar: 'JEDI_WINE_TIMEOUT_MS',
    defaultValue: 120_000,
    min: 5_000,
    max: 900_000,
    unit: 'ms',
    scope: 'per wine_pe worker job',
    source: 'worker/jedi-worker.mjs',
  },
];

export function resolveActiveLimits(env: NodeJS.ProcessEnv = process.env): Array<LimitInventoryEntry & { activeValue: number }> {
  return JEDI_LIMIT_INVENTORY.map((entry) => {
    let activeValue = entry.defaultValue;
    if (entry.envVar && env[entry.envVar]) {
      const parsed = Number(env[entry.envVar]);
      if (Number.isFinite(parsed)) {
        activeValue = Math.min(entry.max, Math.max(entry.min, Math.trunc(parsed)));
      }
    }
    return { ...entry, activeValue };
  });
}

export function buildReaError(input: {
  code: ReaErrorCode;
  category: ReaErrorCategory;
  message: string;
  retryable?: boolean;
  retryClass?: ReaRetryClass;
  remediation: string;
  recovery?: ReaRecoveryAction;
  details?: Record<string, unknown>;
}): ReaErrorContract {
  const retryable = input.retryable ?? false;
  return {
    code: input.code,
    category: input.category,
    message: input.message,
    retryable,
    retry_class: input.retryClass ?? (retryable ? 'same_call' : 'change_first'),
    remediation: { action: input.remediation },
    ...(input.recovery ? { recovery: input.recovery } : {}),
    ...(input.details ? { details: input.details } : {}),
  };
}

export function buildReaEnvelope<TData>(input: {
  tool: string;
  platform: TargetPlatform;
  target: ReaEnvelope<TData>['target'];
  evidence: ReaEvidenceItem[];
  recoveredGraph?: ReaEnvelope<TData>['recoveredGraph'];
  limitations?: ReaLimitationItem[];
  unknowns?: string[];
  nextRecommendedSteps?: ReaNextStep[];
  retainedEvidenceId?: string;
  data: TData;
}): ReaEnvelope<TData> {
  return {
    schemaVersion: JEDI_REA_SCHEMA_VERSION,
    tool: input.tool,
    platform: input.platform,
    target: input.target,
    evidence: input.evidence,
    ...(input.recoveredGraph ? { recoveredGraph: input.recoveredGraph } : {}),
    limitations: input.limitations ?? [],
    unknowns: input.unknowns ?? [],
    nextRecommendedSteps: input.nextRecommendedSteps ?? [],
    ...(input.retainedEvidenceId ? { retainedEvidenceId: input.retainedEvidenceId } : {}),
    data: input.data,
  };
}

export type DoctorScope = 'all' | 'linux' | 'windows' | 'android' | 'dotnet' | 'skills';

export function buildScopedDoctorReport<T extends { ok: boolean }>(
  scope: DoctorScope,
  checks: Record<string, { scopes: readonly DoctorScope[]; ready: boolean; detail: string; remedy?: string }>,
): {
  scope: DoctorScope;
  ready: boolean;
  includedChecks: Array<{ id: string; ready: boolean; detail: string; remedy?: string }>;
  skippedOutsideScope: string[];
} {
  const includedChecks: Array<{ id: string; ready: boolean; detail: string; remedy?: string }> = [];
  const skippedOutsideScope: string[] = [];

  for (const [id, item] of Object.entries(checks)) {
    if (scope === 'all' || item.scopes.includes(scope)) {
      includedChecks.push({ id, ready: item.ready, detail: item.detail, ...(item.remedy ? { remedy: item.remedy } : {}) });
    } else {
      skippedOutsideScope.push(id);
    }
  }

  return {
    scope,
    ready: includedChecks.every((c) => c.ready),
    includedChecks,
    skippedOutsideScope,
  };
}
