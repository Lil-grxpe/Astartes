import crypto from 'node:crypto';
import type {
  AuditRunResult,
  BugReportItem,
  ConsolidatedVerdictSummary,
  WorkerCapabilityId,
  WorkerJobKind,
  WorkerJobRecord,
} from '../src/types/audit.ts';
import { detectNonNativeSourceLanguage } from '../src/utils/auditLogic.ts';
import type { JediStore } from './storage.ts';
import { validateSafeHttpUrl } from './urlSafety.ts';

const WORKER_TOKEN_SETTING_KEY = 'worker_auth_scrypt_hash';
const WORKER_TOKEN_CACHE_TTL_MS = 60_000;
const verifiedTokenCache = new Map<string, number>();

interface StoredWorkerTokenHash {
  salt: string;
  hashHex: string;
  updatedAt: string;
}

function sha256Buf(text: string): Buffer {
  return crypto.createHash('sha256').update(text, 'utf8').digest();
}

export function getWorkerAuthStatus(store: JediStore): {
  configured: boolean;
  source: 'env' | 'sqlite_hash' | 'unset';
} {
  const envTok = (process.env.JEDI_WORKER_TOKEN || '').trim();
  if (envTok.length > 0) {
    return { configured: true, source: 'env' };
  }
  const saved = store.getSetting<StoredWorkerTokenHash>(WORKER_TOKEN_SETTING_KEY);
  if (saved?.salt && saved?.hashHex) {
    return { configured: true, source: 'sqlite_hash' };
  }
  return { configured: false, source: 'unset' };
}

/**
 * Generates a fresh 256-bit worker token, stores ONLY its scrypt salt+hash in SQLite,
 * and returns the raw token once so the operator can configure their Worker node.
 */
export function generateAndStoreWorkerToken(store: JediStore): { token: string; source: 'sqlite_hash' } {
  const token = `jwk_${crypto.randomBytes(24).toString('hex')}`;
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(token, salt, 32).toString('hex');
  store.setSetting(WORKER_TOKEN_SETTING_KEY, {
    salt,
    hashHex: derived,
    updatedAt: new Date().toISOString(),
  } satisfies StoredWorkerTokenHash);
  verifiedTokenCache.clear();
  return { token, source: 'sqlite_hash' };
}

export function extractBearerToken(headerValue: string | undefined): string {
  const raw = String(headerValue || '').trim();
  if (!raw) return '';
  if (raw.toLowerCase().startsWith('bearer ')) {
    return raw.slice(7).trim();
  }
  return raw;
}

export function verifyWorkerBearerToken(
  authHeader: string | undefined,
  xWorkerTokenHeader: string | undefined,
  store: JediStore,
): { ok: boolean; reason?: string } {
  const provided = extractBearerToken(authHeader) || String(xWorkerTokenHeader || '').trim();
  if (!provided) {
    return { ok: false, reason: 'Jeton Worker manquant (Authorization: Bearer <token>).' };
  }

  const envTok = (process.env.JEDI_WORKER_TOKEN || '').trim();
  if (envTok.length > 0) {
    const a = sha256Buf(provided);
    const b = sha256Buf(envTok);
    return crypto.timingSafeEqual(a, b)
      ? { ok: true }
      : { ok: false, reason: 'Jeton Worker invalide (env JEDI_WORKER_TOKEN).' };
  }

  const saved = store.getSetting<StoredWorkerTokenHash>(WORKER_TOKEN_SETTING_KEY);
  if (!saved?.salt || !saved?.hashHex) {
    return {
      ok: false,
      reason: 'Aucun jeton Worker configuré sur le serveur. Générez un jeton dans l’interface Système 2.',
    };
  }

  const cacheKey = sha256Buf(`${provided}:${saved.salt}:${saved.hashHex}`).toString('hex');
  const cachedUntil = verifiedTokenCache.get(cacheKey);
  const now = Date.now();
  if (cachedUntil && cachedUntil > now) {
    return { ok: true };
  }
  if (verifiedTokenCache.size > 64) {
    for (const [k, exp] of verifiedTokenCache.entries()) {
      if (exp <= now) verifiedTokenCache.delete(k);
    }
  }

  const candidate = crypto.scryptSync(provided, saved.salt, 32);
  const expected = Buffer.from(saved.hashHex, 'hex');
  if (candidate.length !== expected.length) {
    return { ok: false, reason: 'Jeton Worker invalide.' };
  }
  const ok = crypto.timingSafeEqual(candidate, expected);
  if (ok) {
    verifiedTokenCache.set(cacheKey, now + WORKER_TOKEN_CACHE_TTL_MS);
    return { ok: true };
  }
  return { ok: false, reason: 'Jeton Worker invalide.' };
}

export function validateStagingUrl(rawUrl: string | undefined): string | undefined {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) return undefined;
  return validateSafeHttpUrl(trimmed, {
    allowLocal: true,
    label: 'URL de staging pour Playwright',
  }).toString();
}

export interface RecommendedWorkerJobSpec {
  kind: WorkerJobKind;
  label: string;
  reason: string;
  requiredCapabilities: WorkerCapabilityId[];
}

export function pickQemuCapability(archRaw: string): WorkerCapabilityId {
  const arch = (archRaw || '').toLowerCase();
  if (arch.includes('mips')) return 'qemu_mips';
  if (arch.includes('ppc') || arch.includes('powerpc')) return 'qemu_ppc';
  if (arch.includes('s390')) return 'qemu_s390x';
  if (arch.includes('riscv')) return 'qemu_riscv64';
  if (arch.includes('aarch64') || arch.includes('arm64')) return 'qemu_aarch64';
  if (arch.includes('arm')) return 'qemu_arm';
  return 'qemu_aarch64';
}

export function recommendWorkerJobsForAudit(
  audit: AuditRunResult,
  stagingUrl?: string,
): RecommendedWorkerJobSpec[] {
  const specs: RecommendedWorkerJobSpec[] = [];

  if (audit.language === 'binary') {
    const elfType = audit.binaryInspection?.elfType;
    const arch = (audit.binaryInspection?.arch || '').toLowerCase();
    const fileName = audit.binaryInspection?.fileName || '';
    const isKernelArtifact = /\.ko$/i.test(fileName) || /bzImage|vmlinux/i.test(fileName);
    const isNativeX86 = /x86|amd64|i[3-6]86/i.test(arch);
    const heapEvidence = `${fileName} ${audit.targetFunction || ''}`;

    specs.push({
      kind: 'ghidra_decompile',
      label: 'Décompilation Ghidra Headless (Pseudo-C complet)',
      reason: 'Reconstruit les signatures et le pseudo-C complet multi-architectures au-delà du lifteur heuristique.',
      requiredCapabilities: ['ghidra'],
    });

    if (elfType === 'PE_EXE' || elfType === 'PE_DLL') {
      specs.push({
        kind: 'pe_extract',
        label: 'Extraction statique PE (overlay, LZMA, Authenticode)',
        reason: 'Carve l’overlay et les payloads embarqués (installeur/MSI compressé), scanne les signatures et vérifie Authenticode sans exécuter le PE.',
        requiredCapabilities: ['pe_extract'],
      });
      specs.push({
        kind: 'wine_pe',
        label: 'Exécution Windows PE sous Wine',
        reason: 'Exécute le binaire Windows dans un préfixe Wine isolé pour observer le comportement Win32 réel.',
        requiredCapabilities: ['wine'],
      });
    } else if (elfType === 'ARCHIVE_JAR_APK') {
      specs.push({
        kind: 'android_apk',
        label: 'Décodage & Inspection JVM / Android APK',
        reason: 'Décompile le manifeste, les classes DEX/JAR et les permissions via apktool/javap.',
        requiredCapabilities: ['android_jvm'],
      });
    } else if (isKernelArtifact) {
      specs.push({
        kind: 'kernel_analysis',
        label: 'Analyse artefact noyau (.ko/vmlinux/bzImage) + QEMU-system',
        reason: 'Inspecte modinfo/symboles noyau et boote l’image sous QEMU-system headless.',
        requiredCapabilities: ['qemu_system'],
      });
    } else if (elfType === 'ET_DYN' || elfType === 'ET_EXEC' || elfType === 'ET_REL') {
      if (!isNativeX86) {
        const qemuCap = pickQemuCapability(arch);
        specs.push({
          kind: 'qemu_exec',
          label: `Émulation dynamique QEMU-user (${arch || 'multi-arch'})`,
          reason: 'Exécute les binaires ELF d’architecture étrangère sous QEMU-user.',
          requiredCapabilities: [qemuCap],
        });
      }
      specs.push({
        kind: 'pwn_analysis',
        label: 'Analyse pwn (checksec, seccomp-tools, gdb/cyclic, ROPgadget, glibc)',
        reason: 'Caractérise les protections, le crash (offset RIP) et les gadgets ROP dans l’image pwn-worker.',
        requiredCapabilities: ['pwn_tools'],
      });
      specs.push({
        kind: 'xref_surface',
        label: 'Surface d’attaque xrefs source→sink (Ghidra/objdump)',
        reason: 'Repère les fonctions atteignables menant vers des sinks mémoire/exec avant le fuzzing.',
        requiredCapabilities: ['ghidra'],
      });
      specs.push({
        kind: 'afl_fuzz',
        label: 'Fuzzing guidé par couverture AFL++',
        reason: 'Lance une campagne AFL++ (-Q si binaire fermé) sur le worker pwn isolé.',
        requiredCapabilities: ['aflpp'],
      });
      if (/libc|heap|malloc|calloc|realloc|\bfree\b|tcache|scanf|gets|strcpy/i.test(heapEvidence)) {
        specs.push({
          kind: 'heap_analysis',
          label: 'Analyse heap/glibc (tcache, safe-linking, hooks)',
          reason: 'Identifie l’allocateur et les techniques heap applicables dans le worker pwn.',
          requiredCapabilities: ['pwn_tools'],
        });
      }
    }
  } else {
    const nonNative = detectNonNativeSourceLanguage(audit.sourceCode);
    if (nonNative) {
      const capMap: Record<string, WorkerCapabilityId> = {
        rust: 'rust',
        go: 'go',
        java: 'java',
        php: 'php',
        csharp: 'csharp',
      };
      const cap = capMap[nonNative.language];
      if (cap) {
        specs.push({
          kind: 'toolchain_test',
          label: `Compilation & Tests natifs ${nonNative.displayName}`,
          reason: `Compile et exécute les tests ${nonNative.displayName} avec ${nonNative.toolchainBinary} sur le Worker lourd.`,
          requiredCapabilities: [cap],
        });
      }
    }

    if (audit.webProbeReport || stagingUrl) {
      specs.push({
        kind: 'playwright_crawl',
        label: 'Crawl & Sondage Headless Playwright (Chromium)',
        reason: 'Teste le rendu DOM, les erreurs console, la réflexion XSS et la navigation authentifiée réelle.',
        requiredCapabilities: ['playwright'],
      });
    }
  }

  return specs;
}

export function computeConsolidatedVerdict(audit: AuditRunResult): ConsolidatedVerdictSummary {
  const jobs = audit.workerJobs ?? [];
  const s1Tests = audit.testResults.filter((r) => !r.id.startsWith('S2-'));
  const s2Tests = audit.testResults.filter((r) => r.id.startsWith('S2-'));

  const combinedPassed = [...s1Tests, ...s2Tests].filter((t) => t.status === 'passed').length;
  const combinedFailed = [...s1Tests, ...s2Tests].filter((t) => t.status !== 'passed').length;

  let ghidraDecompiledCount = 0;
  let playwrightFindingsCount = 0;
  const resolved = new Set<string>();

  for (const job of jobs) {
    if (job.status !== 'completed' || !job.result) continue;
    const hasExecutedTools = Array.isArray(job.result.executedTools) && job.result.executedTools.length > 0;
    const hasTestResults = Array.isArray(job.result.testResults) && job.result.testResults.length > 0;
    if (job.kind === 'ghidra_decompile') {
      const fnCount = job.result.decompiledFunctions?.length ?? (job.result.pseudoC ? 1 : 0);
      ghidraDecompiledCount += fnCount;
      if (fnCount > 0) resolved.add('LIM-BIN-DECOMPILER');
    } else if (job.kind === 'toolchain_test') {
      if (hasTestResults && hasExecutedTools) resolved.add('LIM-LANG-RUNTIME');
    } else if (job.kind === 'qemu_exec') {
      if (hasTestResults || hasExecutedTools) resolved.add('LIM-BIN-FOREIGN-ELF');
    } else if (job.kind === 'wine_pe') {
      if (hasTestResults || hasExecutedTools) resolved.add('LIM-BIN-PE');
    } else if (job.kind === 'android_apk') {
      if (hasTestResults || hasExecutedTools) resolved.add('LIM-BIN-ARCHIVE');
    } else if (job.kind === 'playwright_crawl') {
      const findingsCount = job.result.webFindings?.length ?? 0;
      const screenshotsCount = job.result.screenshotsMeta?.length ?? 0;
      playwrightFindingsCount += findingsCount;
      if (findingsCount > 0 || screenshotsCount > 0 || hasExecutedTools) {
        resolved.add('LIM-WEB-PROBE');
      }
    }
  }

  let system2Status: ConsolidatedVerdictSummary['system2Status'] = 'none';
  if (jobs.length > 0) {
    if (jobs.some((j) => j.status === 'failed')) {
      system2Status = 'partial_failed';
    } else if (jobs.some((j) => j.status === 'running')) {
      system2Status = 'running';
    } else if (jobs.some((j) => j.status === 'queued')) {
      system2Status = 'queued';
    } else {
      system2Status = 'completed';
    }
  }

  const hasFatalS1 = s1Tests.some((t) => t.id === 'SC-TIMEOUT' || t.id === 'SC-SANDBOX-ERROR');
  const system1Status: ConsolidatedVerdictSummary['system1Status'] =
    s1Tests.length === 0 ? 'partial' : hasFatalS1 ? 'partial' : 'completed';

  return {
    system1Status,
    system2Status,
    combinedPassed,
    combinedFailed,
    ghidraDecompiledCount,
    playwrightFindingsCount,
    resolvedLimitationIds: Array.from(resolved),
    updatedAt: new Date().toISOString(),
  };
}

export function dispatchWorkerJobsForAudit(params: {
  store: JediStore;
  audit: AuditRunResult;
  kinds: WorkerJobKind[];
  stagingUrl?: string;
  authHeaderValue?: string;
  libcArtifactId?: string;
}): { createdJobs: WorkerJobRecord[]; updatedAudit: AuditRunResult } {
  const cleanStagingUrl = validateStagingUrl(params.stagingUrl);
  const nonNative = detectNonNativeSourceLanguage(params.audit.sourceCode);
  const createdJobs: WorkerJobRecord[] = [];

  for (const kind of params.kinds) {
    let requiredCapabilities: WorkerCapabilityId[] = ['ghidra'];
    let payloadSummary = '';
    const executionPayload: Record<string, unknown> = {
      auditId: params.audit.id,
      projectName: params.audit.projectName,
      targetFunction: params.audit.targetFunction,
      language: params.audit.language,
      artifactId: params.audit.binaryInspection?.artifactId ?? null,
      fileName: params.audit.binaryInspection?.fileName ?? null,
    };

    if (kind === 'toolchain_test') {
      const langKey = nonNative?.language || params.audit.language;
      const capMap: Record<string, WorkerCapabilityId> = {
        rust: 'rust',
        go: 'go',
        java: 'java',
        php: 'php',
        csharp: 'csharp',
      };
      requiredCapabilities = capMap[langKey] ? [capMap[langKey]] : ['rust'];
      payloadSummary = `Toolchain ${nonNative?.displayName || langKey} · cible ${params.audit.targetFunction}`;
      executionPayload.detectedLanguage = langKey;
      executionPayload.sourceCode = params.audit.sourceCode;
      executionPayload.testCode = params.audit.generatedTestCode;
    } else if (kind === 'ghidra_decompile') {
      requiredCapabilities = ['ghidra'];
      payloadSummary = `Ghidra Headless sur ${params.audit.binaryInspection?.fileName || params.audit.targetFunction}`;
    } else if (kind === 'qemu_exec') {
      const arch = (params.audit.binaryInspection?.arch || '').toLowerCase();
      requiredCapabilities = [pickQemuCapability(arch)];
      payloadSummary = `QEMU-user (${arch || 'aarch64'}) sur ${params.audit.binaryInspection?.fileName || 'binaire'}`;
    } else if (kind === 'pwn_analysis') {
      requiredCapabilities = ['pwn_tools'];
      payloadSummary = `Analyse pwn ELF sur ${params.audit.binaryInspection?.fileName || params.audit.targetFunction}`;
    } else if (kind === 'heap_analysis') {
      requiredCapabilities = ['pwn_tools'];
      payloadSummary = `Analyse heap/glibc sur ${params.audit.binaryInspection?.fileName || params.audit.targetFunction}`;
      if (typeof params.libcArtifactId === 'string' && params.libcArtifactId.trim()) {
        executionPayload.libcArtifactId = params.libcArtifactId.trim();
      }
    } else if (kind === 'kernel_analysis') {
      requiredCapabilities = ['qemu_system'];
      payloadSummary = `Analyse noyau sur ${params.audit.binaryInspection?.fileName || 'artefact noyau'}`;
    } else if (kind === 'afl_fuzz') {
      requiredCapabilities = ['aflpp'];
      payloadSummary = `Fuzzing AFL++ sur ${params.audit.binaryInspection?.fileName || params.audit.targetFunction}`;
      executionPayload.qemuMode = true;
      executionPayload.durationSec = 15;
    } else if (kind === 'xref_surface') {
      requiredCapabilities = ['ghidra'];
      payloadSummary = `Surface xrefs/taint sur ${params.audit.binaryInspection?.fileName || params.audit.targetFunction}`;
    } else if (kind === 'diff_binaries') {
      requiredCapabilities = ['ghidra'];
      payloadSummary = `Binary diffing v1/v2 sur ${params.audit.binaryInspection?.fileName || 'binaire'}`;
    } else if (kind === 'differential_test') {
      requiredCapabilities = ['pwn_tools'];
      payloadSummary = `Test différentiel A vs B sur ${params.audit.binaryInspection?.fileName || 'parseur'}`;
    } else if (kind === 'wine_pe') {
      requiredCapabilities = ['wine'];
      payloadSummary = `Exécution Wine isolée sur ${params.audit.binaryInspection?.fileName || 'target.exe'}`;
    } else if (kind === 'android_apk') {
      requiredCapabilities = ['android_jvm'];
      payloadSummary = `Analyse APK/JAR/DEX sur ${params.audit.binaryInspection?.fileName || 'app.apk'}`;
    } else if (kind === 'playwright_crawl') {
      requiredCapabilities = ['playwright'];
      const target = cleanStagingUrl || params.audit.webProbeReport?.targetUrl || '';
      if (!target) {
        throw new Error('Une URL de staging http(s):// est requise pour lancer un crawl Playwright.');
      }
      payloadSummary = `Crawl Playwright headless sur ${target}`;
      executionPayload.stagingUrl = target;
      if (params.authHeaderValue) {
        executionPayload.authHeaderValue = params.authHeaderValue;
      }
    }

    const job = params.store.createWorkerJob({
      auditId: params.audit.id,
      projectName: params.audit.projectName,
      kind,
      targetFunction: params.audit.targetFunction,
      language: params.audit.language,
      requiredCapabilities,
      payloadSummary,
      stagingUrl: cleanStagingUrl,
      executionPayload,
    });
    createdJobs.push(job);
  }

  const allJobs = params.store.listWorkerJobs(params.audit.id, 50);
  const updatedAudit: AuditRunResult = {
    ...params.audit,
    workerJobs: allJobs,
  };
  updatedAudit.consolidatedVerdict = computeConsolidatedVerdict(updatedAudit);
  params.store.saveAuditRun(updatedAudit);

  return { createdJobs, updatedAudit };
}

export function mergeWorkerJobIntoAudit(
  store: JediStore,
  completedJob: WorkerJobRecord,
): AuditRunResult | null {
  const audit = store.getAuditRun(completedJob.auditId);
  if (!audit) return null;

  const allJobs = store.listWorkerJobs(audit.id, 50);
  const mergedTestResults = [...audit.testResults];
  const mergedBugs = [...audit.bugReports];
  let webProbeReport = audit.webProbeReport;

  if (completedJob.status === 'completed' && completedJob.result) {
    // 1. Merge System 2 testResults cleanly
    for (const r of completedJob.result.testResults ?? []) {
      const normalizedId = r.id.startsWith('S2-') ? r.id : `S2-${r.id}`;
      const existingIdx = mergedTestResults.findIndex((t) => t.id === normalizedId);
      const item = { ...r, id: normalizedId };
      if (existingIdx >= 0) mergedTestResults[existingIdx] = item;
      else mergedTestResults.push(item);

      if (item.status !== 'passed' && !mergedBugs.some((b) => b.testId === normalizedId)) {
        const bugItem: BugReportItem = {
          id: `BUG-${normalizedId}`,
          testId: normalizedId,
          title: `[Système 2] ${item.title}`,
          severity: item.category === 'security' ? 'critique' : 'elevee',
          category: `Système 2 · ${completedJob.kind}`,
          affectedFunction: audit.targetFunction,
          dependencyImpact: ['Worker lourd externe'],
          rootCause: item.errorMessage || item.stderr || completedJob.result.summary,
          reproductionSteps: [
            `Tâche Système 2 ${completedJob.id} (${completedJob.kind})`,
            `Outils exécutés : ${completedJob.result.executedTools.join(', ') || completedJob.kind}`,
          ],
          failingInput: item.inputSummary || completedJob.payloadSummary,
          observedBehavior: item.errorMessage || item.stderr || 'Échec dans le Worker Système 2',
          expectedBehavior: 'Exécution nominale sans crash ni violation de sécurité.',
          recommendedPatch: 'Corrigez la routine signalée puis relancez la vérification consolidée.',
          confidenceNote: `Preuve réelle exécutée sur le Worker ${completedJob.assignedWorkerName || 'Système 2'}.`,
        };
        mergedBugs.push(bugItem);
      }
    }

    // 2. Merge Playwright findings into webProbeReport + BugReports
    if (completedJob.kind === 'playwright_crawl' && completedJob.result.webFindings) {
      const pwFindings = completedJob.result.webFindings;
      webProbeReport = {
        booted: true,
        framework: webProbeReport?.framework || 'Playwright Chromium Headless (Système 2)',
        targetUrl: completedJob.stagingUrl || webProbeReport?.targetUrl,
        routesDiscovered: Math.max(webProbeReport?.routesDiscovered ?? 0, completedJob.result.screenshotsMeta?.length ?? 1),
        probesExecuted: (webProbeReport?.probesExecuted ?? 0) + pwFindings.length,
        findings: [...(webProbeReport?.findings ?? []), ...pwFindings].slice(0, 30),
        honestNote: `Consolidé avec Playwright Chromium (Système 2) : ${pwFindings.filter((f) => f.vulnerable).length} anomalie(s) DOM/HTTP détectée(s).`,
      };

      for (const wf of pwFindings.filter((f) => f.vulnerable)) {
        const bugId = `BUG-PW-${wf.id}`;
        if (!mergedBugs.some((b) => b.id === bugId)) {
          const kindLower = wf.probeKind.toLowerCase();
          const isHeaderOnly = kindLower.includes('header') || kindLower.includes('csp') || kindLower.includes('hsts');
          mergedBugs.push({
            id: bugId,
            testId: wf.id,
            title: `[Playwright S2] ${wf.method} ${wf.path} (${wf.probeKind})`,
            severity:
              kindLower.includes('xss') || wf.statusCode >= 500
                ? 'critique'
                : isHeaderOnly
                  ? 'moyenne'
                  : 'elevee',
            category: 'Sécurité Web Headless (Système 2)',
            affectedFunction: `${wf.method} ${wf.path}`,
            dependencyImpact: ['Navigateur Chromium / DOM'],
            rootCause: wf.detail,
            reproductionSteps: [
              `Playwright headless sur ${completedJob.stagingUrl || wf.path}`,
              `Sonde : ${wf.probeKind} -> HTTP ${wf.statusCode}`,
            ],
            failingInput: wf.path,
            observedBehavior: wf.responseExcerpt || wf.detail,
            expectedBehavior: 'Aucune exception JS console, fuite serveur ou réflexion XSS non échappée.',
            recommendedPatch: 'Échappez les sorties DOM/HTML et appliquez un gestionnaire d’erreurs strict.',
            confidenceNote: 'Confirmé par navigateur Chromium headless dans le Worker Système 2.',
          });
        }
      }
    }
  } else if (completedJob.status === 'failed') {
    const failedId = `S2-FAIL-${completedJob.id}`;
    if (!mergedTestResults.some((t) => t.id === failedId)) {
      mergedTestResults.push({
        id: failedId,
        title: `[Système 2] Échec tâche ${completedJob.kind}`,
        category: 'dependency_fault',
        status: 'error',
        durationMs: 0,
        stdout: '',
        stderr: completedJob.error || 'Tâche worker terminée en échec.',
        errorMessage: completedJob.error || 'Tâche worker terminée en échec.',
      });
    }
  }

  const updatedAudit: AuditRunResult = {
    ...audit,
    testResults: mergedTestResults,
    bugReports: mergedBugs,
    webProbeReport,
    workerJobs: allJobs,
  };
  updatedAudit.consolidatedVerdict = computeConsolidatedVerdict(updatedAudit);
  store.saveAuditRun(updatedAudit);
  return updatedAudit;
}
