import type {
  JediRuntimePreferences,
  JediSandboxPreferences,
  JediWorkerPreferences,
} from '../src/types/audit.ts';
import { getJediStore, type JediStore } from './storage.ts';
import { assertResolvedHostIsSafe, readResponseTextCapped, validateSafeHttpUrl } from './urlSafety.ts';

const PREFS_KEY = 'jedi_runtime_preferences_v1';

export const DEFAULT_JEDI_PREFERENCES: JediRuntimePreferences = {
  ollamaBaseUrl: '',
  sandbox: {
    blockNetwork: true,
    enableLoopbackMock: true,
    enableSanitizers: true,
    isolationRing: 0,
    faultInjectionMode: 'none',
    randomSeed: 42,
    maxCpuSec: 15,
    maxProcesses: 32,
    maxFileSizeMb: 32,
    fuzzBudgetMs: 2200,
    fuzzMaxExecutions: 400,
    allowToolInstall: true,
    offlineOnly: false,
  },
  worker: {
    controlUrlHint: 'http://127.0.0.1:3000',
    defaultWorkerName: 'jedi-heavy-worker-docker',
    defaultStagingUrl: '',
  },
};

function clampInt(val: unknown, fallback: number, min: number, max: number): number {
  const num = Number(val);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(min, Math.min(max, Math.round(num)));
}

function sanitizeHttpUrl(raw: unknown, allowEmpty = true): string {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) {
    return allowEmpty ? '' : 'http://127.0.0.1:11434';
  }
  const parsed = validateSafeHttpUrl(trimmed, { allowLocal: true, label: 'URL de configuration' });
  return parsed.toString().replace(/\/$/, '');
}

function sanitizeStoredHttpUrl(raw: unknown, fallback: string): string {
  try {
    return sanitizeHttpUrl(raw, fallback === '');
  } catch {
    return fallback;
  }
}

export function getJediPreferences(store?: JediStore): JediRuntimePreferences {
  const s = store ?? getJediStore();
  const saved = s.getSetting<Partial<JediRuntimePreferences>>(PREFS_KEY);
  const envOllama = (process.env.OLLAMA_BASE_URL || '').trim().replace(/\/$/, '');
  const sbIn = saved?.sandbox ?? ({} as Partial<JediSandboxPreferences>);
  const wkIn = saved?.worker ?? ({} as Partial<JediWorkerPreferences>);

  const ringRaw = Number(sbIn.isolationRing ?? DEFAULT_JEDI_PREFERENCES.sandbox.isolationRing);
  const isolationRing: 0 | 1 | 2 = ringRaw === 1 ? 1 : ringRaw === 2 ? 2 : 0;
  const faultMode =
    sbIn.faultInjectionMode === 'timeout_or_error' ||
    sbIn.faultInjectionMode === 'corrupt_payload' ||
    sbIn.faultInjectionMode === 'stale_read' ||
    sbIn.faultInjectionMode === 'none'
      ? sbIn.faultInjectionMode
      : DEFAULT_JEDI_PREFERENCES.sandbox.faultInjectionMode;

  const sandbox: JediSandboxPreferences = {
    blockNetwork: sbIn.blockNetwork !== undefined ? Boolean(sbIn.blockNetwork) : DEFAULT_JEDI_PREFERENCES.sandbox.blockNetwork,
    enableLoopbackMock: sbIn.enableLoopbackMock !== undefined ? Boolean(sbIn.enableLoopbackMock) : DEFAULT_JEDI_PREFERENCES.sandbox.enableLoopbackMock,
    enableSanitizers: sbIn.enableSanitizers !== undefined ? Boolean(sbIn.enableSanitizers) : DEFAULT_JEDI_PREFERENCES.sandbox.enableSanitizers,
    isolationRing,
    faultInjectionMode: faultMode,
    randomSeed: clampInt(sbIn.randomSeed, DEFAULT_JEDI_PREFERENCES.sandbox.randomSeed, 1, 2_147_483_647),
    maxCpuSec: clampInt(sbIn.maxCpuSec, DEFAULT_JEDI_PREFERENCES.sandbox.maxCpuSec, 2, 120),
    maxProcesses: clampInt(sbIn.maxProcesses, DEFAULT_JEDI_PREFERENCES.sandbox.maxProcesses, 4, 256),
    maxFileSizeMb: clampInt(sbIn.maxFileSizeMb, DEFAULT_JEDI_PREFERENCES.sandbox.maxFileSizeMb, 1, 512),
    fuzzBudgetMs: clampInt(sbIn.fuzzBudgetMs, DEFAULT_JEDI_PREFERENCES.sandbox.fuzzBudgetMs, 200, 15_000),
    fuzzMaxExecutions: clampInt(sbIn.fuzzMaxExecutions, DEFAULT_JEDI_PREFERENCES.sandbox.fuzzMaxExecutions, 20, 3000),
    allowToolInstall: sbIn.allowToolInstall !== undefined ? Boolean(sbIn.allowToolInstall) : DEFAULT_JEDI_PREFERENCES.sandbox.allowToolInstall,
    offlineOnly: sbIn.offlineOnly !== undefined ? Boolean(sbIn.offlineOnly) : DEFAULT_JEDI_PREFERENCES.sandbox.offlineOnly,
  };

  const worker: JediWorkerPreferences = {
    controlUrlHint: sanitizeStoredHttpUrl(wkIn.controlUrlHint, DEFAULT_JEDI_PREFERENCES.worker.controlUrlHint),
    defaultWorkerName: String(wkIn.defaultWorkerName ?? '').trim().slice(0, 80) || DEFAULT_JEDI_PREFERENCES.worker.defaultWorkerName,
    defaultStagingUrl: sanitizeStoredHttpUrl(wkIn.defaultStagingUrl, DEFAULT_JEDI_PREFERENCES.worker.defaultStagingUrl),
  };

  const ollamaCandidate = saved?.ollamaBaseUrl?.trim() || envOllama || '';

  return {
    ollamaBaseUrl: sanitizeStoredHttpUrl(ollamaCandidate, ''),
    sandbox,
    worker,
    updatedAt: saved?.updatedAt,
  };
}

export function saveJediPreferences(
  patch: {
    ollamaBaseUrl?: string;
    sandbox?: Partial<JediSandboxPreferences>;
    worker?: Partial<JediWorkerPreferences>;
  },
  store?: JediStore,
): JediRuntimePreferences {
  const s = store ?? getJediStore();
  const current = getJediPreferences(s);

  const nextOllama =
    patch.ollamaBaseUrl !== undefined
      ? sanitizeHttpUrl(patch.ollamaBaseUrl, true)
      : current.ollamaBaseUrl;

  const sbIn = patch.sandbox ?? {};
  const ringRaw = Number(sbIn.isolationRing ?? current.sandbox.isolationRing);
  const isolationRing: 0 | 1 | 2 = ringRaw === 1 ? 1 : ringRaw === 2 ? 2 : 0;
  const faultMode =
    sbIn.faultInjectionMode === 'timeout_or_error' ||
    sbIn.faultInjectionMode === 'corrupt_payload' ||
    sbIn.faultInjectionMode === 'stale_read' ||
    sbIn.faultInjectionMode === 'none'
      ? sbIn.faultInjectionMode
      : current.sandbox.faultInjectionMode;

  const nextSandbox: JediSandboxPreferences = {
    blockNetwork:
      sbIn.blockNetwork !== undefined ? Boolean(sbIn.blockNetwork) : current.sandbox.blockNetwork,
    enableLoopbackMock:
      sbIn.enableLoopbackMock !== undefined
        ? Boolean(sbIn.enableLoopbackMock)
        : current.sandbox.enableLoopbackMock,
    enableSanitizers:
      sbIn.enableSanitizers !== undefined
        ? Boolean(sbIn.enableSanitizers)
        : current.sandbox.enableSanitizers,
    isolationRing,
    faultInjectionMode: faultMode,
    randomSeed: clampInt(sbIn.randomSeed, current.sandbox.randomSeed, 1, 2_147_483_647),
    maxCpuSec: clampInt(sbIn.maxCpuSec, current.sandbox.maxCpuSec, 2, 120),
    maxProcesses: clampInt(sbIn.maxProcesses, current.sandbox.maxProcesses, 4, 256),
    maxFileSizeMb: clampInt(sbIn.maxFileSizeMb, current.sandbox.maxFileSizeMb, 1, 512),
    fuzzBudgetMs: clampInt(sbIn.fuzzBudgetMs, current.sandbox.fuzzBudgetMs, 200, 15_000),
    fuzzMaxExecutions: clampInt(sbIn.fuzzMaxExecutions, current.sandbox.fuzzMaxExecutions, 20, 3000),
    allowToolInstall:
      sbIn.allowToolInstall !== undefined
        ? Boolean(sbIn.allowToolInstall)
        : current.sandbox.allowToolInstall,
    offlineOnly:
      sbIn.offlineOnly !== undefined ? Boolean(sbIn.offlineOnly) : current.sandbox.offlineOnly,
  };

  const wkIn = patch.worker ?? {};
  const nextWorker: JediWorkerPreferences = {
    controlUrlHint:
      wkIn.controlUrlHint !== undefined
        ? sanitizeHttpUrl(wkIn.controlUrlHint, false)
        : current.worker.controlUrlHint,
    defaultWorkerName:
      wkIn.defaultWorkerName !== undefined
        ? String(wkIn.defaultWorkerName).trim().slice(0, 80) || DEFAULT_JEDI_PREFERENCES.worker.defaultWorkerName
        : current.worker.defaultWorkerName,
    defaultStagingUrl:
      wkIn.defaultStagingUrl !== undefined
        ? sanitizeHttpUrl(wkIn.defaultStagingUrl, true)
        : current.worker.defaultStagingUrl,
  };

  const next: JediRuntimePreferences = {
    ollamaBaseUrl: nextOllama,
    sandbox: nextSandbox,
    worker: nextWorker,
    updatedAt: new Date().toISOString(),
  };

  s.setSetting(PREFS_KEY, next);
  return next;
}

export function resetJediPreferences(store?: JediStore): JediRuntimePreferences {
  const s = store ?? getJediStore();
  const next: JediRuntimePreferences = {
    ...structuredClone(DEFAULT_JEDI_PREFERENCES),
    ollamaBaseUrl: sanitizeStoredHttpUrl(process.env.OLLAMA_BASE_URL || '', ''),
    updatedAt: new Date().toISOString(),
  };
  s.setSetting(PREFS_KEY, next);
  return next;
}

export async function testOllamaConnection(explicitUrl?: string, store?: JediStore): Promise<{
  reachable: boolean;
  baseUrl: string;
  models: string[];
  detail: string;
}> {
  const prefs = getJediPreferences(store);
  const raw = explicitUrl !== undefined ? explicitUrl : prefs.ollamaBaseUrl;
  const baseUrl = sanitizeHttpUrl(raw || 'http://127.0.0.1:11434', false);
  const parsed = validateSafeHttpUrl(baseUrl, { allowLocal: true, label: 'Ollama' });
  await assertResolvedHostIsSafe(parsed.hostname, { allowLocal: true });

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 2500);
  try {
    const resp = await fetch(`${baseUrl}/api/tags`, {
      redirect: 'manual',
      signal: controller.signal,
    });
    if (resp.status >= 300 && resp.status < 400) {
      await resp.body?.cancel().catch(() => undefined);
      return {
        reachable: false,
        baseUrl,
        models: [],
        detail: `Redirection HTTP ${resp.status} refusée pour ${baseUrl}`,
      };
    }
    if (!resp.ok) {
      await resp.body?.cancel().catch(() => undefined);
      return {
        reachable: false,
        baseUrl,
        models: [],
        detail: `Ollama a répondu HTTP ${resp.status} sur ${baseUrl}`,
      };
    }
    const text = await readResponseTextCapped(resp, 512 * 1024);
    const json = JSON.parse(text) as { models?: Array<{ name?: string }> };
    const models = Array.isArray(json.models)
      ? json.models.map((m) => String(m?.name || '')).filter(Boolean)
      : [];
    return {
      reachable: true,
      baseUrl,
      models,
      detail: `${models.length} modèle(s) local(aux) détecté(s) sur ${baseUrl}`,
    };
  } catch (err: unknown) {
    return {
      reachable: false,
      baseUrl,
      models: [],
      detail: err instanceof Error ? `Injoignable (${err.message})` : `Ollama injoignable sur ${baseUrl}`,
    };
  } finally {
    clearTimeout(timer);
  }
}
