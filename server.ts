import 'dotenv/config';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import express from 'express';
import { resolveApiToken } from './server/apiToken.ts';
import { sliceProgramAst } from './server/astSlicer.ts';
import { registerAtlasAndResearchRoutes } from './server/atlasRoutes.ts';
import { getOrCompileBuiltinElf, inspectAndSliceElfBinary } from './server/binaryAnalyzer.ts';
import { runCoverageGuidedFuzzing } from './server/fuzzEngine.ts';
import { generateCoverageGapTests } from './server/geminiAnalyzer.ts';
import { getProvidersSnapshot, syncProvidersFromModelsDev } from './server/llmProvidersRouter.ts';
import { runMutationTestingInSandbox } from './server/mutationTester.ts';
import { runFullAuditPipeline } from './server/orchestrator.ts';
import { executeInSandbox, verifyPatchInSandbox } from './server/sandboxRunner.ts';
import { provisionSandboxTools, runConfinedSandboxCommands } from './server/sandboxToolchain.ts';
import {
  getJediPreferences,
  resetJediPreferences,
  saveJediPreferences,
  testOllamaConnection,
} from './server/settingsManager.ts';
import { getJediStore } from './server/storage.ts';
import { validateToolInstallRequest } from './server/toolInstall.ts';
import { researchToolsForTarget } from './server/toolResearcher.ts';
import {
  detectCoverageFuzzers,
  generateFuzzHarness,
  runAflFuzzCampaign,
  runLibFuzzerCampaign,
} from './server/aflFuzzRunner.ts';
import { analyzeXrefAttackSurface } from './server/xrefSurfaceAnalyzer.ts';
import { diffBinaries } from './server/binaryDiffer.ts';
import { runDifferentialTest } from './server/differentialTester.ts';
import { runLightweightSymbolicSeedHelper, type SymbolicTemplateKind } from './server/symbolicSeedHelper.ts';
import { inspectProtectionSurface } from './server/protectionInspector.ts';
import { RE_METHODOLOGY_CAPABILITIES } from './server/limitations.ts';
import { getReKnowledgeBase } from './server/reKnowledgeBase.ts';
import {
  BUILTIN_EVAL_CASES,
  evaluateTrajectoriesAgainstSuite,
  exportVerifiedTrajectoriesJsonl,
  extractTrajectoriesFromRuns,
  loadEvalSuiteFromDirectory,
} from './server/reTrajectoryEval.ts';
import {
  dispatchWorkerJobsForAudit,
  generateAndStoreWorkerToken,
  getWorkerAuthStatus,
  mergeWorkerJobIntoAudit,
  pickQemuCapability,
  recommendWorkerJobsForAudit,
  validateStagingUrl,
  verifyWorkerBearerToken,
} from './server/workerManager.ts';
import {
  assertPwnNativeExecutionAllowed,
  clampEmulateSteps,
  getMaxArtifactBytes,
  getSecurityPolicySnapshot,
  MAX_BINARY_EMULATE_BYTES,
  MAX_BINARY_EMULATE_RESPONSE_BYTES,
} from './server/securityPolicy.ts';
import {
  emulateLinuxElfInSandbox,
  emulatePeImageInSandbox,
} from './src/utils/cpuEmulator.ts';
import { analyzeElfBinaryComplete, isElfBinary } from './src/utils/elfAnalyzer.ts';
import { analyzePeBinaryComplete, isPeBinary } from './src/utils/peAnalyzer.ts';
import {
  buildArchitectureIndex,
  findArchitecturePaths,
  getKHopNeighborhood,
  searchSymbols,
} from './src/utils/architectureIndex.ts';
import {
  applyTargetFunctionPatch,
  detectLanguageFromCode,
  mergeCoverageTests,
  parseArchitectureContext,
  validateAuditInput,
} from './src/utils/auditLogic.ts';
import type {
  AuditPipelineProgress,
  AuditProfile,
  AuditRunResult,
  SandboxExecutionOptions,
  SupportedLanguage,
  TestScenario,
  WorkerCapabilityId,
  WorkerJobKind,
  WorkerJobResult,
} from './src/types/audit.ts';

const execFileAsync = promisify(execFile);
const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '127.0.0.1';
const JSON_LIMIT = process.env.JEDI_JSON_LIMIT || '15mb';
const VALID_LANGUAGES: SupportedLanguage[] = ['typescript', 'javascript', 'python', 'c', 'binary'];

function sha256Digest(value: string): Buffer {
  return crypto.createHash('sha256').update(value, 'utf8').digest();
}

function isWorkerAuthenticatedRoute(reqPath: string): boolean {
  return (
    reqPath === '/api/workers/register' ||
    reqPath === '/api/workers/claim' ||
    reqPath.startsWith('/api/workers/jobs/') ||
    reqPath.startsWith('/api/workers/artifacts/')
  );
}

async function checkBinary(bin: string): Promise<boolean> {
  try {
    await execFileAsync('which', [bin], { timeout: 2000 });
    return true;
  } catch {
    return false;
  }
}

function normalizeProfile(raw: unknown): AuditProfile {
  if (raw === 'pbt_fuzz' || raw === 'deep_coverage') return raw;
  return 'targeted';
}

function normalizeLanguage(raw: unknown, sourceCode: string): SupportedLanguage {
  if (typeof raw === 'string' && VALID_LANGUAGES.includes(raw as SupportedLanguage)) {
    return raw as SupportedLanguage;
  }
  return detectLanguageFromCode(sourceCode);
}

async function resolveBinaryInput(params: {
  binaryArtifactId?: string;
  binaryBase64?: string;
  binaryFileName?: string;
  binaryPresetId?: string;
}): Promise<{ buffer?: Buffer; binaryPath?: string; artifactId?: string; fileName: string } | null> {
  if (params.binaryArtifactId && params.binaryArtifactId.trim()) {
    const artifact = getJediStore().getBinaryArtifact(params.binaryArtifactId.trim());
    if (!artifact) {
      throw new Error(`Artefact binaire introuvable ou expiré: ${params.binaryArtifactId}`);
    }
    return {
      binaryPath: artifact.diskPath,
      artifactId: artifact.id,
      fileName: params.binaryFileName?.trim() || artifact.fileName,
    };
  }
  if (params.binaryBase64 && params.binaryBase64.trim()) {
    const cleanB64 = params.binaryBase64.replace(/^data:[^;]+;base64,/, '').trim();
    return {
      buffer: Buffer.from(cleanB64, 'base64'),
      fileName: params.binaryFileName?.trim() || 'uploaded_target.elf',
    };
  }
  if (params.binaryPresetId && params.binaryPresetId.trim()) {
    const builtin = await getOrCompileBuiltinElf(params.binaryPresetId.trim());
    return { buffer: builtin.buffer, fileName: builtin.fileName };
  }
  return null;
}

async function startServer() {
  const app = express();
  app.disable('x-powered-by');

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
  });

  // Lightweight in-memory rate limiting for /api routes (API-04 / S2-14).
  const rateBuckets = new Map<string, { count: number; resetAt: number }>();
  app.use('/api', (req, res, next) => {
    const fullPath = `/api${req.path}`;
    const isSensitive =
      fullPath === '/api/workers/token' ||
      fullPath === '/api/artifacts/upload' ||
      fullPath === '/api/audit/run' ||
      fullPath === '/api/sandbox/command';
    const windowMs = 60_000;
    const limit = isSensitive ? 30 : fullPath === '/api/workers/claim' ? 120 : 240;
    const clientIp = String(req.socket.remoteAddress || 'unknown');
    const bucketKey = `${clientIp}:${isSensitive ? 'sens' : fullPath === '/api/workers/claim' ? 'claim' : 'std'}`;
    const now = Date.now();
    if (rateBuckets.size > 2048) {
      for (const [k, b] of rateBuckets.entries()) {
        if (b.resetAt <= now) rateBuckets.delete(k);
      }
    }
    const existing = rateBuckets.get(bucketKey);
    if (!existing || existing.resetAt <= now) {
      rateBuckets.set(bucketKey, { count: 1, resetAt: now + windowMs });
      next();
      return;
    }
    if (existing.count >= limit) {
      res.setHeader('Retry-After', String(Math.max(1, Math.ceil((existing.resetAt - now) / 1000))));
      res.status(429).json({ error: 'Trop de requêtes. Réessayez dans un instant.' });
      return;
    }
    existing.count += 1;
    next();
  });

  // Cross-origin CSRF guard on state-changing browser requests (API-05).
  app.use('/api', (req, res, next) => {
    if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') {
      next();
      return;
    }
    const originHeader = String(req.headers.origin || '').trim();
    if (!originHeader) {
      next();
      return;
    }
    try {
      const originHost = new URL(originHeader).host.toLowerCase();
      const expectedHost = String(req.headers['x-forwarded-host'] || req.headers.host || '')
        .split(',')[0]
        .trim()
        .toLowerCase();
      if (expectedHost && originHost !== expectedHost) {
        res.status(403).json({ error: 'Origine HTTP non autorisée.' });
        return;
      }
    } catch {
      res.status(403).json({ error: 'En-tête Origin invalide.' });
      return;
    }
    next();
  });

  // API token guard for the control plane when JEDI_API_TOKEN or $JEDI_STORE_DIR/api-token is configured.
  const storeDirForToken = process.env.JEDI_STORE_DIR || path.join(process.cwd(), '.jedi-store');
  const apiToken = resolveApiToken(process.env, storeDirForToken) || '';
  if (apiToken) {
    const expectedHash = sha256Digest(apiToken);
    app.use('/api', (req, res, next) => {
      const fullPath = `/api${req.path}`;
      if (fullPath === '/api/health' || isWorkerAuthenticatedRoute(fullPath)) {
        next();
        return;
      }
      const authHeader = String(req.headers.authorization || '').trim();
      const bearer = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
      const provided = bearer || String(req.headers['x-jedi-api-token'] || '').trim();
      if (!provided || !crypto.timingSafeEqual(sha256Digest(provided), expectedHash)) {
        res.status(401).json({ error: 'Jeton API manquant ou invalide.' });
        return;
      }
      next();
    });
  }

  // Streaming disk-backed binary upload (bounded by JEDI_MAX_UPLOAD_MB, default 1024 MB)
  app.post('/api/artifacts/upload', async (req, res) => {
    const rawName = String(req.headers['x-jedi-filename'] ?? req.query.fileName ?? 'target.bin');
    try {
      const artifact = await getJediStore().saveBinaryArtifactFromStream(req, rawName);
      res.json({
        artifactId: artifact.id,
        fileName: artifact.fileName,
        sizeBytes: artifact.sizeBytes,
        sha256: artifact.sha256,
        streamedFromDisk: true,
      });
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Échec du téléversement binaire en streaming.';
      res.status(400).json({ error: message });
    }
  });

  // Bounded static + virtual-CPU emulation endpoint for Rust desktop and API clients
  app.post(
    '/api/sandbox/binary-emulate',
    express.raw({ type: 'application/octet-stream', limit: MAX_BINARY_EMULATE_BYTES }),
    (req, res) => {
      const payload = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
      if (payload.length < 64) {
        res.status(400).json({ error: 'Fichier trop court pour une émulation bornée (min 64 octets).' });
        return;
      }
      if (payload.length > MAX_BINARY_EMULATE_BYTES) {
        res.status(413).json({ error: 'Binaire supérieur à la limite de 48 Mio.' });
        return;
      }

      const rawFileName = String(req.headers['x-jedi-file-name'] ?? req.headers['x-jedi-filename'] ?? 'target.bin')
        .replace(/[\r\n\0/\\]/g, '_')
        .slice(0, 128) || 'target.bin';
      const maxSteps = clampEmulateSteps(req.headers['x-jedi-max-steps']);
      const u8 = new Uint8Array(payload);

      try {
        let responseBody: Record<string, unknown>;
        if (isElfBinary(u8)) {
          const emu = emulateLinuxElfInSandbox(u8, { maxSteps });
          let staticFormat: string = emu.format;
          let staticMachine: string = emu.machine;
          let staticWarning: string | undefined;
          try {
            const elf = analyzeElfBinaryComplete(u8, rawFileName);
            staticFormat = elf.project.carteMeta?.binaire.format ?? staticFormat;
            staticMachine = elf.project.carteMeta?.binaire.machine ?? staticMachine;
          } catch (metaErr: unknown) {
            staticWarning = metaErr instanceof Error ? metaErr.message : 'Métadonnées ELF partielles.';
          }
          responseBody = {
            mode: 'bounded_virtual_cpu_elf',
            nativeExecution: false,
            fileName: rawFileName,
            sizeBytes: payload.length,
            format: staticFormat,
            machine: staticMachine,
            maxSteps,
            stepsExecuted: emu.stepsExecuted,
            stopReason: emu.stopReason,
            exitCode: emu.exitCode,
            syscalls: emu.syscalls.slice(0, 100),
            stdout: emu.stdout.slice(0, 64 * 1024),
            stderr: emu.stderr.slice(0, 64 * 1024),
            entryVa: emu.entryVa,
            finalRegisters: emu.finalRegisters,
            mappedSegments: emu.mappedSegments.slice(0, 32),
            ...(staticWarning ? { staticWarning } : {}),
          };
        } else if (isPeBinary(u8)) {
          const peEmu = emulatePeImageInSandbox(u8, { maxSteps });
          if (!peEmu) {
            res.status(400).json({ error: 'Image PE invalide ou architecture non prise en charge (x86/x86-64 requis).' });
            return;
          }
          let machine = peEmu.is64 ? 'x86-64' : 'x86-32';
          let obfuscationSignals: unknown[] = [];
          let staticWarning: string | undefined;
          try {
            const pe = analyzePeBinaryComplete(u8, rawFileName);
            machine = pe.project.carteMeta?.binaire.machine ?? machine;
            obfuscationSignals = (pe.project.carteMeta?.obfuscationSignals ?? []).slice(0, 20);
          } catch (metaErr: unknown) {
            staticWarning = metaErr instanceof Error ? metaErr.message : 'Métadonnées PE partielles.';
          }
          responseBody = {
            mode: 'bounded_virtual_cpu_pe',
            nativeExecution: false,
            fileName: rawFileName,
            sizeBytes: payload.length,
            format: peEmu.is64 ? 'PE32+' : 'PE32',
            machine,
            imageBase: `0x${peEmu.imageBase.toString(16)}`,
            entryVa: `0x${peEmu.entryVa.toString(16)}`,
            oepVa: peEmu.oepVa !== null ? `0x${peEmu.oepVa.toString(16)}` : null,
            oepRva: peEmu.oepRva,
            maxSteps,
            stepsExecuted: peEmu.stepsExecuted,
            stopReason: peEmu.stopReason,
            totalWrittenBytes: peEmu.totalWrittenBytes,
            writtenRegions: peEmu.writtenRegions.slice(0, 32).map((r) => ({
              va: `0x${r.va.toString(16)}`,
              size: r.bytes.length,
            })),
            resolvedApis: peEmu.resolvedApis.slice(0, 60),
            executionLog: peEmu.executionLog.slice(0, 120),
            obfuscationSignals,
            ...(staticWarning ? { staticWarning } : {}),
          };
        } else {
          res.status(400).json({ error: 'Format binaire non pris en charge (PE ou ELF requis).' });
          return;
        }

        const serialized = JSON.stringify(responseBody);
        if (Buffer.byteLength(serialized, 'utf8') > MAX_BINARY_EMULATE_RESPONSE_BYTES) {
          res.status(200).json({
            truncated: true,
            mode: responseBody.mode,
            nativeExecution: false,
            fileName: rawFileName,
            sizeBytes: payload.length,
            stopReason: responseBody.stopReason,
          });
          return;
        }
        res.type('application/json').send(serialized);
      } catch (err: unknown) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Échec de l’émulation CPU bornée.',
        });
      }
    },
  );

  app.use(express.json({ limit: JSON_LIMIT }));
  registerAtlasAndResearchRoutes(app);

  app.get('/api/health', async (_req, res) => {
    const [
      nodeOk,
      pythonOk,
      gccOk,
      gppOk,
      objdumpOk,
      unshareOk,
      rustcOk,
      goOk,
      javacOk,
      phpOk,
      qemuAarch64Ok,
      qemuArmOk,
      qemuRiscvOk,
    ] = await Promise.all([
      checkBinary('node'),
      checkBinary('python3'),
      checkBinary('gcc'),
      checkBinary('g++'),
      checkBinary('objdump'),
      checkBinary('unshare'),
      checkBinary('rustc'),
      checkBinary('go'),
      checkBinary('javac'),
      checkBinary('php'),
      checkBinary('qemu-aarch64').then((ok) => ok || checkBinary('qemu-aarch64-static')),
      checkBinary('qemu-arm').then((ok) => ok || checkBinary('qemu-arm-static')),
      checkBinary('qemu-riscv64').then((ok) => ok || checkBinary('qemu-riscv64-static')),
    ]);
    res.json({
      status: 'ok',
      runtimes: {
        typescript: nodeOk,
        javascript: nodeOk,
        python: pythonOk,
        c: gccOk,
        cpp: gppOk,
        binary: gccOk && objdumpOk,
        unshare: unshareOk,
        qemu: {
          aarch64: qemuAarch64Ok,
          arm: qemuArmOk,
          riscv64: qemuRiscvOk,
        },
        externalToolchains: {
          rust: rustcOk,
          go: goOk,
          java: javacOk,
          php: phpOk,
        },
      },
      geminiConfigured: Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'),
      apiTokenRequired: Boolean(apiToken),
      securityPolicy: getSecurityPolicySnapshot(),
      storage: getJediStore().getStorageStats(),
    });
  });

  app.get('/api/security/policy', (_req, res) => {
    res.json(getSecurityPolicySnapshot());
  });

  app.get('/api/runs', (req, res) => {
    const limit = Number(req.query.limit) || 30;
    const store = getJediStore();
    res.json({
      runs: store.listAuditRuns(limit),
      stats: store.getStorageStats(),
    });
  });

  app.get('/api/runs/:id', (req, res) => {
    const run = getJediStore().getAuditRun(req.params.id);
    if (!run) {
      res.status(404).json({ error: 'Campagne introuvable dans SQLite.' });
      return;
    }
    res.json(run);
  });

  app.delete(['/api/runs/:id', '/api/audits/:id'], (req, res) => {
    const deleted = getJediStore().deleteAuditRun(req.params.id);
    res.json({ deleted });
  });

  app.get('/api/corpus', (_req, res) => {
    const store = getJediStore();
    res.json({
      stats: store.getStorageStats(),
      targets: store.listAllCorpusStats(),
    });
  });

  app.post('/api/ast/slice', async (req, res) => {
    const body = (req.body || {}) as {
      language?: SupportedLanguage;
      sourceCode?: string;
      targetFunction?: string;
    };
    const sourceCode = String(body.sourceCode ?? '');
    const targetFunction = String(body.targetFunction ?? '').trim();
    if (!sourceCode.trim() || !targetFunction) {
      res.status(400).json({ error: 'Le code source et la fonction cible sont requis pour le slicing AST.' });
      return;
    }
    try {
      const language = normalizeLanguage(body.language, sourceCode);
      const slice = await sliceProgramAst({ language, sourceCode, targetFunction });
      res.json(slice);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Échec du slicing AST.';
      res.status(500).json({ error: message });
    }
  });

  app.post('/api/fuzz/run', async (req, res) => {
    const body = (req.body || {}) as {
      projectName?: string;
      language?: SupportedLanguage;
      sourceCode?: string;
      targetFunction?: string;
      budgetMs?: number;
      maxExecutions?: number;
      seed?: number;
      sandboxOptions?: SandboxExecutionOptions;
    };
    const sourceCode = String(body.sourceCode ?? '');
    const targetFunction = String(body.targetFunction ?? '').trim();
    if (!sourceCode.trim() || !targetFunction) {
      res.status(400).json({ error: 'Le code source et la fonction cible sont requis pour le fuzzing greybox.' });
      return;
    }
    try {
      const language = normalizeLanguage(body.language, sourceCode);
      const report = await runCoverageGuidedFuzzing({
        projectName: String(body.projectName ?? 'jedi-target').trim() || 'jedi-target',
        language,
        sourceCode,
        targetFunction,
        budgetMs: typeof body.budgetMs === 'number' ? body.budgetMs : 2200,
        maxExecutions: typeof body.maxExecutions === 'number' ? body.maxExecutions : 400,
        seed: typeof body.seed === 'number' ? body.seed : body.sandboxOptions?.randomSeed ?? 42,
        options: body.sandboxOptions,
      });
      res.json(report);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Échec du fuzzing greybox.';
      res.status(500).json({ error: message });
    }
  });

  app.get('/api/providers', (_req, res) => {
    res.json(getProvidersSnapshot());
  });

  app.post('/api/providers/sync', async (_req, res) => {
    const updated = await syncProvidersFromModelsDev();
    res.json(updated);
  });

  // Recherche ponctuelle sur le JSON architectural complet sans l'injecter dans le LLM (Section 2.4)
  app.post('/api/architecture/query', (req, res) => {
    const body = (req.body || {}) as {
      architectureRaw?: string;
      targetFunction?: string;
      mode?: 'search' | 'khop' | 'paths';
      query?: string;
      toQuery?: string;
      hops?: number;
    };

    const fullArch = parseArchitectureContext(String(body.architectureRaw ?? ''), body.targetFunction);
    const index = buildArchitectureIndex(fullArch);
    const mode = body.mode ?? 'search';
    const q = String(body.query ?? body.targetFunction ?? '').trim();

    if (mode === 'khop') {
      const subgraph = getKHopNeighborhood(index, q, typeof body.hops === 'number' ? body.hops : 2);
      res.json({
        mode,
        totalNodesInFullGraph: index.totalNodes,
        totalEdgesInFullGraph: index.totalEdges,
        subgraph,
      });
      return;
    }

    if (mode === 'paths') {
      const pathResult = findArchitecturePaths(index, q, body.toQuery, 5);
      res.json({
        mode,
        totalNodesInFullGraph: index.totalNodes,
        totalEdgesInFullGraph: index.totalEdges,
        pathResult,
      });
      return;
    }

    const hits = searchSymbols(index, q, 12);
    res.json({
      mode: 'search',
      totalNodesInFullGraph: index.totalNodes,
      totalEdgesInFullGraph: index.totalEdges,
      hits,
    });
  });

  // Recherche web d'outils adaptés à l'artefact + provisionnement Phase 1 isolé
  app.post('/api/tools/research', async (req, res) => {
    const body = (req.body || {}) as {
      providerId?: string;
      modelId?: string;
      language?: SupportedLanguage;
      sourceCode?: string;
      targetFunction?: string;
      suspicionNotes?: string;
      binaryArtifactId?: string;
      binaryBase64?: string;
      binaryFileName?: string;
      binaryPresetId?: string;
      installInSandbox?: boolean;
    };

    try {
      const sourceCode = String(body.sourceCode ?? '');
      const language = normalizeLanguage(body.language, sourceCode);
      const targetFunction = String(body.targetFunction ?? '').trim() || 'target';
      const resolvedBin =
        language === 'binary'
          ? await resolveBinaryInput({
              binaryArtifactId: body.binaryArtifactId,
              binaryBase64: body.binaryBase64,
              binaryFileName: body.binaryFileName,
              binaryPresetId: body.binaryPresetId,
            })
          : null;

      const binaryInspection = resolvedBin
        ? await inspectAndSliceElfBinary({
            binaryBuffer: resolvedBin.buffer,
            binaryPath: resolvedBin.binaryPath,
            artifactId: resolvedBin.artifactId,
            fileName: resolvedBin.fileName,
            targetSymbols: [targetFunction],
          })
        : undefined;

      const report = await researchToolsForTarget({
        providerId: String(body.providerId ?? 'google'),
        modelId: String(body.modelId ?? 'gemini-4-hydrogen'),
        language,
        targetFunction,
        suspicionNotes: String(body.suspicionNotes ?? ''),
        binaryInspection,
      });

      if (body.installInSandbox) {
        const toolsDir = path.join(getJediStore().baseDir, 'sandbox-tools', crypto.randomUUID());
        report.recommendedTools = await provisionSandboxTools({
          toolsDir,
          recommendations: report.recommendedTools,
          allowNetworkInstall: true,
        });
      }

      res.json(report);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Échec de la recherche d’outils.';
      res.status(500).json({ error: message });
    }
  });

  // Exécution de commandes confinées dans le sandbox scellé (CLONE_NEWNET, cible RO 0444)
  app.post('/api/sandbox/command', async (req, res) => {
    const body = (req.body || {}) as {
      language?: SupportedLanguage;
      sourceCode?: string;
      binaryArtifactId?: string;
      binaryBase64?: string;
      binaryFileName?: string;
      binaryPresetId?: string;
      cmd?: string;
      args?: string[];
    };

    const cmd = String(body.cmd ?? '').trim();
    if (!cmd) {
      res.status(400).json({ error: 'Commande sandbox requise.' });
      return;
    }

    try {
      const sourceCode = String(body.sourceCode ?? '');
      const language = normalizeLanguage(body.language, sourceCode);
      const resolvedBin =
        language === 'binary'
          ? await resolveBinaryInput({
              binaryArtifactId: body.binaryArtifactId,
              binaryBase64: body.binaryBase64,
              binaryFileName: body.binaryFileName,
              binaryPresetId: body.binaryPresetId,
            })
          : null;

      const traces = await runConfinedSandboxCommands({
        language,
        sourceCode,
        binaryBuffer: resolvedBin?.buffer,
        binaryPath: resolvedBin?.binaryPath,
        binaryFileName: resolvedBin?.fileName,
        commands: [{ cmd, args: Array.isArray(body.args) ? body.args.map(String) : [] }],
        triggeredBy: 'user',
      });
      res.json({ trace: traces[0], traces });
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Échec de la commande confinée.';
      res.status(400).json({ error: message });
    }
  });

  // Inspection & découpe ciblée d'un binaire (streaming disque sans limite de taille) + corrélation JSON <-> Binaire
  app.post('/api/binary/inspect', async (req, res) => {
    const body = (req.body || {}) as {
      binaryArtifactId?: string;
      binaryBase64?: string;
      binaryFileName?: string;
      binaryPresetId?: string;
      targetFunction?: string;
      architectureRaw?: string;
    };

    try {
      const resolved = await resolveBinaryInput(body);
      if (!resolved) {
        res.status(400).json({ error: 'Aucun binaire ou preset binaire fourni.' });
        return;
      }

      const fullArch = parseArchitectureContext(String(body.architectureRaw ?? ''), body.targetFunction);
      const index = buildArchitectureIndex(fullArch);
      const target = String(body.targetFunction ?? '').trim();
      const kHop = target ? getKHopNeighborhood(index, target, 1) : null;

      const sliceTargets = Array.from(
        new Set([
          ...(target ? [target] : []),
          ...(kHop?.binaryTargets.slice(0, 3).map((t) => t.name) ?? []),
        ]),
      );

      const summary = await inspectAndSliceElfBinary({
        binaryBuffer: resolved.buffer,
        binaryPath: resolved.binaryPath,
        artifactId: resolved.artifactId,
        fileName: resolved.fileName,
        targetSymbols: sliceTargets,
        architecture: fullArch,
      });

      res.json(summary);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Échec de l’inspection du binaire.';
      res.status(400).json({ error: message });
    }
  });

  app.post('/api/audit/run', async (req, res) => {
    const body = (req.body || {}) as {
      projectName?: string;
      language?: SupportedLanguage;
      profile?: AuditProfile;
      providerId?: string;
      modelId?: string;
      subagentProviderId?: string;
      subagentModelId?: string;
      sourceCode?: string;
      architectureRaw?: string;
      targetFunction?: string;
      suspicionNotes?: string;
      binaryArtifactId?: string;
      binaryBase64?: string;
      binaryFileName?: string;
      binaryPresetId?: string;
      workspaceProjectId?: string;
      workspaceNodeId?: string;
      allowToolInstall?: boolean;
      sandboxOptions?: SandboxExecutionOptions;
    };

    const projectName = String(body.projectName ?? '').trim();
    const sourceCode = String(body.sourceCode ?? '');
    const architectureRaw = String(body.architectureRaw ?? '');
    const targetFunction = String(body.targetFunction ?? '').trim();
    const suspicionNotes = String(body.suspicionNotes ?? '').trim();
    const profile = normalizeProfile(body.profile);
    const providerId = String(body.providerId ?? 'google').trim() || 'google';
    const modelId = String(body.modelId ?? 'gemini-4-hydrogen').trim() || 'gemini-4-hydrogen';
    const subagentProviderId = String(body.subagentProviderId ?? providerId).trim() || providerId;
    const subagentModelId = String(body.subagentModelId ?? modelId).trim() || modelId;
    const language = normalizeLanguage(body.language, sourceCode);

    if (language === 'binary') {
      if (!projectName || !targetFunction) {
        res.status(400).json({ error: 'Le nom du projet et le symbole binaire cible sont requis.' });
        return;
      }
    } else if (!body.workspaceProjectId) {
      const validation = validateAuditInput({ projectName, sourceCode, targetFunction });
      if (!validation.valid) {
        res.status(400).json({ error: validation.errors.join(' ') });
        return;
      }
    }

    res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');

    const emit = (event: AuditPipelineProgress | { stage: 'complete'; result: AuditRunResult }) => {
      res.write(JSON.stringify(event) + '\n');
    };

    try {
      const resolvedBin =
        language === 'binary'
          ? await resolveBinaryInput({
              binaryArtifactId: body.binaryArtifactId,
              binaryBase64: body.binaryBase64,
              binaryFileName: body.binaryFileName,
              binaryPresetId: body.binaryPresetId,
            })
          : null;

      if (language === 'binary' && !resolvedBin && !body.workspaceProjectId) {
        throw new Error('Mode Binaire sélectionné sans binaire téléversé ni preset compilé.');
      }

      const result = await runFullAuditPipeline({
        projectName,
        language,
        profile,
        providerId,
        modelId,
        subagentProviderId,
        subagentModelId,
        sourceCode,
        architectureRaw,
        targetFunction,
        suspicionNotes,
        binaryBuffer: resolvedBin?.buffer,
        binaryPath: resolvedBin?.binaryPath,
        artifactId: resolvedBin?.artifactId,
        binaryFileName: resolvedBin?.fileName,
        workspaceProjectId: body.workspaceProjectId,
        workspaceNodeId: body.workspaceNodeId,
        allowToolInstall: body.allowToolInstall,
        sandboxOptions: body.sandboxOptions,
        onProgress: emit,
      });

      emit({ stage: 'complete', result });
      res.end();
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Erreur inattendue durant l’épreuve.';
      emit({
        stage: 'error',
        message,
      });
      res.end();
    }
  });

  app.post(['/api/audit/cover-gaps', '/api/audit/coverage-gap'], async (req, res) => {
    const body = (req.body || {}) as {
      providerId?: string;
      modelId?: string;
      language?: SupportedLanguage;
      sourceCode?: string;
      testCode?: string;
      existingTestCode?: string;
      scenarios?: TestScenario[];
      existingScenarios?: TestScenario[];
      uncoveredLines?: number[];
      targetFunction?: string;
      sandboxOptions?: SandboxExecutionOptions;
    };

    const sourceCode = String(body.sourceCode ?? '');
    const testCode = String(body.testCode ?? body.existingTestCode ?? '');
    const targetFunction = String(body.targetFunction ?? '').trim() || 'cible';
    const providerId = String(body.providerId ?? 'google').trim() || 'google';
    const modelId = String(body.modelId ?? 'gemini-4-hydrogen').trim() || 'gemini-4-hydrogen';
    const uncoveredLines = Array.isArray(body.uncoveredLines)
      ? body.uncoveredLines.map((n) => Number(n)).filter((n) => Number.isInteger(n) && n > 0)
      : [];

    if (!sourceCode.trim() || !testCode.trim()) {
      res.status(400).json({ error: 'Le code source et la suite de tests existante sont requis.' });
      return;
    }
    if (uncoveredLines.length === 0) {
      res.status(400).json({ error: 'Aucune ligne non couverte à cibler.' });
      return;
    }

    const language = normalizeLanguage(body.language, sourceCode);

    try {
      const gapGen = await generateCoverageGapTests({
        providerId,
        modelId,
        language,
        sourceCode,
        existingTestCode: testCode,
        uncoveredLines,
        targetFunction,
      });

      const mergedTestCode = mergeCoverageTests(language, testCode, gapGen.additionalTestCode);
      const existingScenarios = Array.isArray(body.scenarios)
        ? body.scenarios
        : Array.isArray(body.existingScenarios)
          ? body.existingScenarios
          : [];
      const mergedScenarios = [...existingScenarios, ...gapGen.addedScenarios];

      const sandboxRes = await executeInSandbox({
        language,
        sourceCode,
        testCode: mergedTestCode,
        scenarios: mergedScenarios,
        options: body.sandboxOptions,
      });

      res.json({
        testCode: mergedTestCode,
        mergedTestCode,
        scenarios: mergedScenarios,
        allScenarios: mergedScenarios,
        addedScenarios: gapGen.addedScenarios,
        sandbox: sandboxRes,
        results: sandboxRes.results,
        coverage: sandboxRes.coverage,
        rawOutput: sandboxRes.rawOutput,
      });
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Échec de la génération guidée par couverture.';
      res.status(500).json({ error: message });
    }
  });

  app.post(['/api/audit/mutation-test', '/api/audit/mutation'], async (req, res) => {
    const body = (req.body || {}) as {
      language?: SupportedLanguage;
      sourceCode?: string;
      testCode?: string;
      targetFunction?: string;
      scenarios?: TestScenario[];
      sandboxOptions?: SandboxExecutionOptions;
    };

    const sourceCode = String(body.sourceCode ?? '');
    const testCode = String(body.testCode ?? '');
    const targetFunction = String(body.targetFunction ?? '').trim();

    if (!sourceCode.trim() || !testCode.trim()) {
      res.status(400).json({ error: 'Le code source et les tests sont requis pour le Mutation Testing.' });
      return;
    }

    const language = normalizeLanguage(body.language, sourceCode);
    if (language === 'binary') {
      res.status(400).json({ error: 'Le Mutation Testing s’applique aux cibles avec code source (TS/JS/Python/C).' });
      return;
    }

    try {
      const report = await runMutationTestingInSandbox({
        language,
        sourceCode,
        testCode,
        targetFunction,
        scenarios: Array.isArray(body.scenarios) ? body.scenarios : [],
        options: body.sandboxOptions,
        maxMutants: 8,
      });
      res.json(report);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Échec du Mutation Testing.';
      res.status(500).json({ error: message });
    }
  });

  app.post('/api/audit/verify-patch', async (req, res) => {
    const body = (req.body || {}) as {
      bugId?: string;
      language?: SupportedLanguage;
      originalSourceCode?: string;
      patchedSourceCode?: string;
      targetFunction?: string;
      fullPatchedFunction?: string;
      testCode?: string;
      scenarios?: TestScenario[];
    };

    const bugId = String(body.bugId ?? 'BUG-01').trim();
    const originalSourceCode = String(body.originalSourceCode ?? '');
    const targetFunction = String(body.targetFunction ?? '').trim();
    const testCode = String(body.testCode ?? '');

    if (!originalSourceCode.trim() || !testCode.trim()) {
      res.status(400).json({ error: 'Le code source original et la suite de tests sont requis pour vérifier le correctif.' });
      return;
    }

    let patchedSourceCode = typeof body.patchedSourceCode === 'string' ? body.patchedSourceCode : '';
    if (!patchedSourceCode.trim() && body.fullPatchedFunction && targetFunction) {
      const applied = applyTargetFunctionPatch(originalSourceCode, targetFunction, body.fullPatchedFunction);
      if (applied) {
        patchedSourceCode = applied;
      }
    }

    if (!patchedSourceCode.trim()) {
      res.status(400).json({
        error: `Impossible d'appliquer automatiquement le correctif sur la fonction \`${targetFunction || 'cible'}\`.`,
      });
      return;
    }

    const language = normalizeLanguage(body.language, originalSourceCode);

    try {
      const verification = await verifyPatchInSandbox({
        bugId,
        language,
        originalSourceCode,
        patchedSourceCode,
        targetFunction,
        testCode,
        scenarios: Array.isArray(body.scenarios) ? body.scenarios : [],
      });
      res.json(verification);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Échec de la vérification différentielle du correctif.';
      res.status(500).json({ error: message });
    }
  });

  app.post('/api/sandbox/execute', async (req, res) => {
    const body = (req.body || {}) as {
      language?: SupportedLanguage;
      sourceCode?: string;
      testCode?: string;
      scenarios?: TestScenario[];
      binaryArtifactId?: string;
      binaryBase64?: string;
      binaryFileName?: string;
      binaryPresetId?: string;
      sandboxOptions?: SandboxExecutionOptions;
    };

    const sourceCode = String(body.sourceCode ?? '');
    const testCode = String(body.testCode ?? '');
    const language = normalizeLanguage(body.language, sourceCode);

    if ((!sourceCode.trim() && language !== 'binary') || !testCode.trim()) {
      res.status(400).json({ error: 'Le code cible et le code de test sont requis pour l’exécution en sandbox.' });
      return;
    }

    try {
      const resolvedBin =
        language === 'binary'
          ? await resolveBinaryInput({
              binaryArtifactId: body.binaryArtifactId,
              binaryBase64: body.binaryBase64,
              binaryFileName: body.binaryFileName,
              binaryPresetId: body.binaryPresetId,
            })
          : null;

      const sandboxRes = await executeInSandbox({
        language,
        sourceCode,
        testCode,
        scenarios: Array.isArray(body.scenarios) ? body.scenarios : [],
        binaryBuffer: resolvedBin?.buffer,
        binaryPath: resolvedBin?.binaryPath,
        binaryFileName: resolvedBin?.fileName,
        options: body.sandboxOptions,
      });
      res.json(sandboxRes);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Échec de l’exécution en sandbox.';
      res.status(500).json({ error: message });
    }
  });

  // --- Centralized Application Settings & Maintenance ---

  app.get('/api/settings', (_req, res) => {
    try {
      const store = getJediStore();
      const preferences = getJediPreferences(store);
      res.json({
        preferences,
        firecrawlHasServerKey: Boolean(process.env.FIRECRAWL_API_KEY?.trim()),
        storage: store.getStorageStats(),
      });
    } catch (err: unknown) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Erreur lecture paramètres.' });
    }
  });

  app.post('/api/settings', (req, res) => {
    try {
      const store = getJediStore();
      const body = (req.body || {}) as Parameters<typeof saveJediPreferences>[0];
      const preferences = saveJediPreferences(body, store);
      res.json({
        preferences,
        providersSnapshot: getProvidersSnapshot(),
      });
    } catch (err: unknown) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Paramètres invalides.' });
    }
  });

  app.post('/api/settings/reset', (_req, res) => {
    try {
      const store = getJediStore();
      const preferences = resetJediPreferences(store);
      res.json({
        preferences,
        providersSnapshot: getProvidersSnapshot(),
      });
    } catch (err: unknown) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Erreur réinitialisation paramètres.' });
    }
  });

  app.post('/api/settings/ollama/test', async (req, res) => {
    try {
      const body = (req.body || {}) as { baseUrl?: string };
      const result = await testOllamaConnection(body.baseUrl, getJediStore());
      res.json(result);
    } catch (err: unknown) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'URL Ollama invalide.' });
    }
  });

  app.delete('/api/storage/corpus', (_req, res) => {
    try {
      const store = getJediStore();
      const removed = store.clearFuzzCorpus();
      res.json({ removed, storage: store.getStorageStats() });
    } catch (err: unknown) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Erreur purge corpus.' });
    }
  });

  // --- Second System: Heavy Worker Control Plane & Consolidated Verdict Bridge ---

  const VALID_WORKER_KINDS = new Set<WorkerJobKind>([
    'toolchain_test',
    'qemu_exec',
    'ghidra_decompile',
    'playwright_crawl',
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
  ]);
  const VALID_WORKER_CAPS = new Set<WorkerCapabilityId>([
    'rust',
    'go',
    'java',
    'php',
    'csharp',
    'qemu_aarch64',
    'qemu_arm',
    'qemu_riscv64',
    'ghidra',
    'playwright',
    'firecrawl',
    'wine',
    'android_jvm',
    'qemu_mips',
    'qemu_ppc',
    'qemu_s390x',
    'qemu_system',
    'pwn_tools',
    'aflpp',
    'pe_extract',
    'tool_install',
  ]);

  app.get('/api/workers', (req, res) => {
    try {
      const store = getJediStore();
      const auditId = typeof req.query.auditId === 'string' ? req.query.auditId : undefined;
      res.json({
        authStatus: getWorkerAuthStatus(store),
        workers: store.listWorkerNodes(),
        jobs: store.listWorkerJobs(auditId, 50),
      });
    } catch (err: unknown) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Erreur lecture workers.' });
    }
  });

  app.post('/api/workers/token', (req, res) => {
    const remoteAddr = String(req.socket.remoteAddress || '').trim();
    const isLocalSocket =
      remoteAddr === '127.0.0.1' || remoteAddr === '::1' || remoteAddr === '::ffff:127.0.0.1';
    if (!apiToken && !isLocalSocket) {
      res.status(403).json({
        error:
          'Génération de jeton Worker refusée à distance sans JEDI_API_TOKEN. Configurez JEDI_API_TOKEN ou appelez depuis la boucle locale.',
      });
      return;
    }
    try {
      const store = getJediStore();
      const generated = generateAndStoreWorkerToken(store);
      res.json({
        token: generated.token,
        source: generated.source,
        envOverrideActive: Boolean((process.env.JEDI_WORKER_TOKEN || '').trim()),
      });
    } catch (err: unknown) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Erreur génération jeton.' });
    }
  });

  app.delete('/api/workers/:id', (req, res) => {
    try {
      res.json({ deleted: getJediStore().deleteWorkerNode(req.params.id) });
    } catch (err: unknown) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Erreur suppression worker.' });
    }
  });

  app.get('/api/worker-jobs', (req, res) => {
    try {
      const auditId = typeof req.query.auditId === 'string' ? req.query.auditId : undefined;
      res.json({ jobs: getJediStore().listWorkerJobs(auditId, 60) });
    } catch (err: unknown) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Erreur lecture tâches worker.' });
    }
  });

  app.get('/api/worker-jobs/:id', (req, res) => {
    const entry = getJediStore().getWorkerJobWithPayload(req.params.id);
    if (!entry) {
      res.status(404).json({ error: 'Tâche worker introuvable.' });
      return;
    }
    res.json({ job: entry.job });
  });

  app.post('/api/worker-jobs/:id/cancel', (req, res) => {
    const job = getJediStore().cancelWorkerJob(req.params.id);
    if (!job) {
      res.status(404).json({ error: 'Tâche worker introuvable.' });
      return;
    }
    res.json({ job });
  });

  app.post('/api/worker-jobs/direct', (req, res) => {
    const store = getJediStore();
    const body = (req.body || {}) as {
      kind?: string;
      targetFunction?: string;
      arch?: string;
      stagingUrl?: string;
      fileName?: string;
      binaryBase64?: string;
      artifactId?: string;
      timeoutMs?: unknown;
      args?: unknown;
      durationSec?: unknown;
      seed?: unknown;
      fileInputArg?: unknown;
      qemuMode?: unknown;
      manager?: string;
      packages?: unknown;
    };
    const kind = String(body.kind ?? '') as WorkerJobKind;
    if (!VALID_WORKER_KINDS.has(kind)) {
      res.status(400).json({ error: `Type de tâche worker invalide : "${kind}".` });
      return;
    }
    try {
      assertPwnNativeExecutionAllowed(kind);
      let artifactId: string | null = null;
      let fileName: string | null = null;
      const maxArtifactBytes = getMaxArtifactBytes();
      if (typeof body.artifactId === 'string' && body.artifactId.trim()) {
        // Artefact téléversé en streaming via POST /api/artifacts/upload :
        // c'est le chemin viable au-delà de la limite JSON (JEDI_JSON_LIMIT).
        const existing = store.getBinaryArtifact(body.artifactId.trim());
        if (!existing) {
          res.status(404).json({
            error: 'Artefact pré-uploadé introuvable. Téléversez d\'abord le binaire via POST /api/artifacts/upload (streaming), puis passez son artifactId.',
          });
          return;
        }
        artifactId = existing.id;
        fileName = String(body.fileName || existing.fileName).replace(/[\r\n\0/\\]/g, '_').slice(0, 128) || existing.fileName;
      } else if (typeof body.binaryBase64 === 'string' && body.binaryBase64.trim()) {
        const buf = Buffer.from(body.binaryBase64, 'base64');
        if (buf.length === 0 || buf.length > maxArtifactBytes) {
          res.status(400).json({
            error: `Taille de binaire invalide (max ${maxArtifactBytes} octets, JEDI_MAX_ARTIFACT_MB). Au-delà de la limite JSON, téléversez en streaming via POST /api/artifacts/upload puis passez artifactId.`,
          });
          return;
        }
        const safeName = String(body.fileName || 'target.bin').replace(/[\r\n\0/\\]/g, '_').slice(0, 128) || 'target.bin';
        const saved = store.saveBinaryArtifactFromBuffer(buf, safeName);
        artifactId = saved.id;
        fileName = saved.fileName;
      } else if (kind !== 'playwright_crawl' && kind !== 'tool_install') {
        res.status(400).json({ error: 'Un binaire (binaryBase64 ou artifactId pré-uploadé en streaming) est requis pour ce type de tâche worker.' });
        return;
      }

      const targetFunction = String(body.targetFunction || 'main').slice(0, 160);
      const arch = String(body.arch || '').toLowerCase();
      let requiredCapabilities: WorkerCapabilityId[] = ['ghidra'];
      let jobLanguage: 'typescript' | 'javascript' | 'python' | 'binary' =
        kind === 'playwright_crawl' ? 'typescript' : 'binary';
      let payloadSummary = `${kind} · ${fileName || targetFunction}`;
      const executionPayload: Record<string, unknown> = {
        projectName: fileName || 'opencode-remote',
        targetFunction,
        language: jobLanguage,
        artifactId,
        fileName,
      };
      if (kind === 'qemu_exec') requiredCapabilities = [pickQemuCapability(arch)];
      else if (kind === 'wine_pe') {
        requiredCapabilities = ['wine'];
        const wineTimeoutMs = Math.floor(Number(body.timeoutMs));
        if (Number.isFinite(wineTimeoutMs) && wineTimeoutMs > 0) {
          executionPayload.timeoutMs = Math.min(wineTimeoutMs, 900_000);
        }
        if (Array.isArray(body.args)) {
          executionPayload.args = body.args
            .filter((a): a is string => typeof a === 'string')
            .map((a) => a.slice(0, 256))
            .slice(0, 16);
        }
      }
      else if (kind === 'pe_extract') requiredCapabilities = ['pe_extract'];
      else if (kind === 'android_apk') requiredCapabilities = ['android_jvm'];
      else if (kind === 'kernel_analysis') requiredCapabilities = ['qemu_system'];
      else if (kind === 'afl_fuzz') {
        requiredCapabilities = ['aflpp'];
        const durSec = Math.floor(Number(body.durationSec));
        if (Number.isFinite(durSec) && durSec > 0) {
          executionPayload.durationSec = Math.min(durSec, 300);
        }
        if (typeof body.seed === 'string' && body.seed) {
          executionPayload.seed = body.seed.slice(0, 4096);
        }
        if (body.fileInputArg === true) executionPayload.fileInputArg = true;
        if (body.qemuMode === true) executionPayload.qemuMode = true;
      }
      else if (kind === 'pwn_analysis' || kind === 'heap_analysis' || kind === 'differential_test') {
        requiredCapabilities = ['pwn_tools'];
      } else if (kind === 'tool_install') {
        const validated = validateToolInstallRequest(body.manager, body.packages);
        requiredCapabilities = ['tool_install'];
        jobLanguage =
          validated.manager === 'pip'
            ? 'python'
            : validated.manager === 'npm'
              ? 'javascript'
              : 'binary';
        executionPayload.language = jobLanguage;
        executionPayload.manager = validated.manager;
        executionPayload.packages = validated.packages;
        payloadSummary = `tool_install · ${validated.manager}: ${validated.packages.join(', ')}`;
      }
      const stagingUrl =
        kind === 'playwright_crawl' && typeof body.stagingUrl === 'string'
          ? validateStagingUrl(body.stagingUrl)
          : undefined;
      if (kind === 'playwright_crawl') {
        if (!stagingUrl) {
          res.status(400).json({ error: 'Une URL http(s):// valide (stagingUrl) est requise.' });
          return;
        }
        requiredCapabilities = ['playwright'];
        executionPayload.stagingUrl = stagingUrl;
        payloadSummary = `${kind} · ${stagingUrl}`;
      }

      const job = store.createWorkerJob({
        auditId: `opencode-${crypto.randomUUID().slice(0, 8)}`,
        projectName: fileName || 'opencode-remote',
        targetFunction,
        language: jobLanguage,
        kind,
        requiredCapabilities,
        payloadSummary,
        stagingUrl,
        executionPayload,
      });
      res.json({
        job,
        onlineWorkers: store.listWorkerNodes().filter((w) => w.status === 'online').length,
      });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Erreur dispatch direct worker.';
      const status = msg.includes('JEDI_PWN_NATIVE_EXEC') ? 403 : 400;
      res.status(status).json({ error: msg });
    }
  });

  app.get('/api/audits/:id/worker-recommendations', (req, res) => {
    const audit = getJediStore().getAuditRun(req.params.id);
    if (!audit) {
      res.status(404).json({ error: 'Campagne introuvable.' });
      return;
    }
    res.json({ recommendations: recommendWorkerJobsForAudit(audit) });
  });

  app.post('/api/audits/:id/worker-dispatch', (req, res) => {
    const store = getJediStore();
    const audit = store.getAuditRun(req.params.id);
    if (!audit) {
      res.status(404).json({ error: 'Campagne introuvable.' });
      return;
    }

    const body = (req.body || {}) as {
      kinds?: unknown[];
      stagingUrl?: string;
      authHeaderValue?: string;
      libcArtifactId?: unknown;
    };
    const kinds = (Array.isArray(body.kinds) ? body.kinds : [])
      .map(String)
      .filter((k): k is WorkerJobKind => VALID_WORKER_KINDS.has(k as WorkerJobKind));
    if (kinds.length === 0) {
      res.status(400).json({ error: 'Sélectionnez au moins une tâche valide pour le Système 2.' });
      return;
    }
    if (kinds.includes('tool_install')) {
      res.status(400).json({
        error: 'Utilisez /api/worker-jobs/direct avec manager et packages pour tool_install.',
      });
      return;
    }

    try {
      for (const kind of kinds) {
        assertPwnNativeExecutionAllowed(kind);
      }
      const dispatched = dispatchWorkerJobsForAudit({
        store,
        audit,
        kinds,
        stagingUrl: typeof body.stagingUrl === 'string' ? body.stagingUrl : undefined,
        authHeaderValue: typeof body.authHeaderValue === 'string' ? body.authHeaderValue : undefined,
        libcArtifactId: typeof body.libcArtifactId === 'string' ? body.libcArtifactId : undefined,
      });
      res.json(dispatched);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Erreur dispatch Système 2.';
      const status = msg.includes('JEDI_PWN_NATIVE_EXEC') ? 403 : 400;
      res.status(status).json({ error: msg });
    }
  });

  // Remote Worker Node Authenticated Endpoints
  app.post('/api/workers/register', (req, res) => {
    const store = getJediStore();
    const auth = verifyWorkerBearerToken(
      req.headers.authorization,
      req.headers['x-jedi-worker-token'] as string | undefined,
      store,
    );
    if (!auth.ok) {
      res.status(401).json({ error: auth.reason || 'Non autorisé.' });
      return;
    }

    const body = (req.body || {}) as {
      id?: string;
      name?: string;
      hostname?: string;
      platform?: string;
      capabilities?: unknown[];
      versions?: Record<string, string>;
      activeJobId?: string | null;
    };
    const id = String(body.id || '').trim() || `worker-${crypto.randomUUID().slice(0, 8)}`;
    const caps = (Array.isArray(body.capabilities) ? body.capabilities : [])
      .map(String)
      .filter((c): c is WorkerCapabilityId => VALID_WORKER_CAPS.has(c as WorkerCapabilityId));

    const node = store.upsertWorkerNode({
      id,
      name: String(body.name || 'Jedi-Heavy-Worker'),
      hostname: String(body.hostname || 'docker-host'),
      platform: String(body.platform || 'linux-x64'),
      capabilities: caps,
      versions: body.versions && typeof body.versions === 'object' ? body.versions : {},
      activeJobId: body.activeJobId ?? null,
    });
    res.json({ worker: node });
  });

  app.post('/api/workers/claim', (req, res) => {
    const store = getJediStore();
    const auth = verifyWorkerBearerToken(
      req.headers.authorization,
      req.headers['x-jedi-worker-token'] as string | undefined,
      store,
    );
    if (!auth.ok) {
      res.status(401).json({ error: auth.reason || 'Non autorisé.' });
      return;
    }

    const body = (req.body || {}) as {
      workerId?: string;
      name?: string;
      capabilities?: unknown[];
    };
    const workerId = String(body.workerId || '').trim();
    if (!workerId) {
      res.status(400).json({ error: 'workerId requis.' });
      return;
    }
    const caps = (Array.isArray(body.capabilities) ? body.capabilities : [])
      .map(String)
      .filter((c): c is WorkerCapabilityId => VALID_WORKER_CAPS.has(c as WorkerCapabilityId));

    const claimed = store.claimNextWorkerJob(workerId, String(body.name || workerId), caps);
    res.json(claimed ? { job: claimed.job, executionPayload: claimed.executionPayload } : { job: null });
  });

  app.post('/api/workers/jobs/:id/complete', (req, res) => {
    const store = getJediStore();
    const auth = verifyWorkerBearerToken(
      req.headers.authorization,
      req.headers['x-jedi-worker-token'] as string | undefined,
      store,
    );
    if (!auth.ok) {
      res.status(401).json({ error: auth.reason || 'Non autorisé.' });
      return;
    }

    const body = (req.body || {}) as {
      workerId?: string;
      status?: unknown;
      result?: WorkerJobResult;
      error?: string;
    };
    if (body.status !== 'completed' && body.status !== 'failed') {
      res.status(400).json({ error: 'Statut invalide (completed ou failed requis).' });
      return;
    }
    let job: ReturnType<ReturnType<typeof getJediStore>['completeWorkerJob']>;
    try {
      job = store.completeWorkerJob({
        jobId: req.params.id,
        workerId: String(body.workerId || ''),
        status: body.status,
        result: body.result,
        error: body.error,
      });
    } catch (err: unknown) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Résultat worker invalide.' });
      return;
    }
    if (!job) {
      res.status(404).json({ error: 'Tâche worker introuvable.' });
      return;
    }

    const updatedAudit = mergeWorkerJobIntoAudit(store, job);
    res.json({ job, audit: updatedAudit });
  });

  // Restitution worker → plan de contrôle : un job (pe_extract, wine_pe…)
  // téléverse les fichiers extraits (MSI carvé, artefacts Wine…) en streaming
  // brut. Authentifié par le jeton worker, plafonné par JEDI_MAX_UPLOAD_MB.
  app.post('/api/workers/artifacts/upload', async (req, res) => {
    const store = getJediStore();
    const auth = verifyWorkerBearerToken(
      req.headers.authorization,
      req.headers['x-jedi-worker-token'] as string | undefined,
      store,
    );
    if (!auth.ok) {
      res.status(401).json({ error: auth.reason || 'Non autorisé.' });
      return;
    }
    const rawName = String(req.headers['x-jedi-filename'] ?? req.query.fileName ?? 'extracted.bin');
    try {
      const artifact = await store.saveBinaryArtifactFromStream(req, rawName);
      res.json({
        artifactId: artifact.id,
        fileName: artifact.fileName,
        sizeBytes: artifact.sizeBytes,
        sha256: artifact.sha256,
      });
    } catch (err: unknown) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Échec de la restitution worker.' });
    }
  });

  app.get('/api/workers/artifacts/:id', (req, res) => {
    const store = getJediStore();
    const auth = verifyWorkerBearerToken(
      req.headers.authorization,
      req.headers['x-jedi-worker-token'] as string | undefined,
      store,
    );
    if (!auth.ok) {
      res.status(401).json({ error: auth.reason || 'Non autorisé.' });
      return;
    }

    if (!store.isArtifactReferencedByActiveJob(req.params.id)) {
      res.status(403).json({ error: 'Artefact non associé à une tâche worker active.' });
      return;
    }

    const artifact = store.getBinaryArtifact(req.params.id);
    if (!artifact) {
      res.status(404).json({ error: 'Artefact introuvable.' });
      return;
    }
    const resolved = path.resolve(artifact.diskPath);
    if (!resolved.startsWith(store.artifactsDir + path.sep) || !fs.existsSync(resolved)) {
      res.status(403).json({ error: 'Chemin artefact refusé.' });
      return;
    }
    try {
      const realArtifactsDir = fs.realpathSync(store.artifactsDir);
      const realResolved = fs.realpathSync(resolved);
      if (!realResolved.startsWith(realArtifactsDir + path.sep)) {
        res.status(403).json({ error: 'Chemin artefact refusé.' });
        return;
      }
      res.sendFile(realResolved);
    } catch {
      res.status(403).json({ error: 'Chemin artefact refusé.' });
    }
  });

  // Reverse Engineering methods API (1–4 complete, 5–6 intentionally lightweight)
  const checkSafeRePath = (raw: unknown): string | null => {
    const cleaned = String(raw ?? '').trim();
    if (!cleaned || cleaned.includes('\0') || /[\r\n]/.test(cleaned)) return null;
    const isDenied = (candidate: string): boolean => {
      const norm = candidate.replace(/\\/g, '/').toLowerCase();
      return /^\/etc\/(shadow|gshadow|sudoers|master\.passwd)(\/|$)|\/\.ssh(\/|$)|\/\.gnupg(\/|$)|\/\.aws(\/|$)|\/\.env(\.|$)|\.jedi-store\/jedi\.sqlite/.test(
        norm,
      );
    };
    const resolved = path.resolve(cleaned);
    if (isDenied(cleaned) || isDenied(resolved)) return null;
    try {
      if (fs.existsSync(resolved)) {
        const real = fs.realpathSync(resolved);
        if (isDenied(real)) return null;
        return real;
      }
    } catch {
      return null;
    }
    return cleaned;
  };

  app.get('/api/re/capabilities', async (_req, res) => {
    const fuzzers = await detectCoverageFuzzers();
    res.json({ capabilities: RE_METHODOLOGY_CAPABILITIES, fuzzers });
  });

  app.post('/api/re/harness', (req, res) => {
    const body = (req.body || {}) as { targetFunction?: string; mode?: string; language?: string; includeHeader?: string };
    const out = generateFuzzHarness({
      targetFunction: String(body.targetFunction || 'parse_input'),
      mode: body.mode === 'afl_persistent' ? 'afl_persistent' : 'libfuzzer',
      language: body.language === 'cpp' ? 'cpp' : 'c',
      includeHeader: body.includeHeader ? String(body.includeHeader) : undefined,
    });
    res.json(out);
  });

  app.post('/api/re/fuzz', async (req, res) => {
    try {
      const body = (req.body || {}) as {
        engine?: string;
        binaryPath?: string;
        sourceCode?: string;
        sourceFileName?: string;
        durationSec?: number;
        qemuMode?: boolean;
        fileInputArg?: boolean;
        triageCrashes?: boolean;
      };
      if (body.engine === 'libfuzzer') {
        const code = String(body.sourceCode || '');
        if (!code.trim()) {
          res.status(400).json({ error: 'sourceCode requis pour libFuzzer.' });
          return;
        }
        const report = await runLibFuzzerCampaign({
          sourceFiles: [{ fileName: String(body.sourceFileName || 'harness.c'), content: code }],
          durationSec: Number(body.durationSec) || 10,
        });
        res.json(report);
        return;
      }
      const binPath = checkSafeRePath(body.binaryPath);
      if (!binPath) {
        res.status(400).json({ error: 'binaryPath valide requis pour AFL++.' });
        return;
      }
      const report = await runAflFuzzCampaign({
        binaryPath: binPath,
        durationSec: Number(body.durationSec) || 15,
        qemuMode: Boolean(body.qemuMode),
        fileInputArg: Boolean(body.fileInputArg),
        triageCrashes: Boolean(body.triageCrashes),
      });
      res.json(report);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Erreur fuzzing' });
    }
  });

  app.post('/api/re/xrefs', async (req, res) => {
    try {
      const body = (req.body || {}) as { binaryPath?: string; useGhidra?: boolean; maxDepth?: number; maxPaths?: number };
      const binPath = checkSafeRePath(body.binaryPath);
      if (!binPath) {
        res.status(400).json({ error: 'binaryPath valide requis.' });
        return;
      }
      const report = await analyzeXrefAttackSurface({
        binaryPath: binPath,
        useGhidra: body.useGhidra !== false,
        maxDepth: Number(body.maxDepth) || 6,
        maxPaths: Number(body.maxPaths) || 50,
      });
      res.json(report);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Erreur analyse xrefs' });
    }
  });

  app.post('/api/re/diff-bin', async (req, res) => {
    try {
      const body = (req.body || {}) as { binaryPathA?: string; binaryPathB?: string; useGhidra?: boolean };
      const pathA = checkSafeRePath(body.binaryPathA);
      const pathB = checkSafeRePath(body.binaryPathB);
      if (!pathA || !pathB) {
        res.status(400).json({ error: 'binaryPathA et binaryPathB valides requis.' });
        return;
      }
      const report = await diffBinaries({ binaryPathA: pathA, binaryPathB: pathB, useGhidra: body.useGhidra !== false });
      res.json(report);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Erreur binary diffing' });
    }
  });

  app.post('/api/re/diff-test', async (req, res) => {
    try {
      const body = (req.body || {}) as {
        binaryPathA?: string;
        binaryPathB?: string;
        mode?: string;
        maxExecutions?: number;
        compareStdout?: boolean;
      };
      const pathA = checkSafeRePath(body.binaryPathA);
      const pathB = checkSafeRePath(body.binaryPathB);
      if (!pathA || !pathB) {
        res.status(400).json({ error: 'binaryPathA et binaryPathB valides requis.' });
        return;
      }
      const report = await runDifferentialTest({
        binaryPathA: pathA,
        binaryPathB: pathB,
        mode: body.mode === 'argv' ? 'argv' : 'stdin',
        maxExecutions: Number(body.maxExecutions) || 80,
        compareStdout: body.compareStdout !== false,
      });
      res.json(report);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Erreur test différentiel' });
    }
  });

  app.post('/api/re/sym-seed', async (req, res) => {
    try {
      const body = (req.body || {}) as {
        template?: string;
        binaryPath?: string;
        magicHex?: string;
        targetSum?: number;
        byteLength?: number;
        findAddress?: string;
        execute?: boolean;
      };
      const rawTpl = String(body.template || 'magic_bytes');
      const template: SymbolicTemplateKind =
        rawTpl === 'linear_checksum' || rawTpl === 'angr_find_branch' || rawTpl === 'custom' ? rawTpl : 'magic_bytes';
      const safeBin = body.binaryPath ? checkSafeRePath(body.binaryPath) ?? undefined : undefined;
      const report = await runLightweightSymbolicSeedHelper({
        template,
        binaryPath: safeBin,
        magicHex: body.magicHex,
        targetSum: typeof body.targetSum === 'number' ? body.targetSum : undefined,
        byteLength: Number(body.byteLength) || 8,
        findAddress: body.findAddress,
        execute: Boolean(body.execute),
      });
      res.json(report);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Erreur aide symbolique' });
    }
  });

  app.post('/api/re/protect-info', async (req, res) => {
    try {
      const body = (req.body || {}) as { binaryPath?: string };
      const binPath = checkSafeRePath(body.binaryPath);
      if (!binPath) {
        res.status(400).json({ error: 'binaryPath valide requis.' });
        return;
      }
      const report = await inspectProtectionSurface(binPath);
      res.json(report);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Erreur détection protections' });
    }
  });

  app.get('/api/re/kb', (req, res) => {
    const kb = getReKnowledgeBase();
    const query = String(req.query.q ?? '');
    const category = typeof req.query.cat === 'string' && req.query.cat.trim() ? req.query.cat.trim() : undefined;
    const limit = Number(req.query.limit) || 6;
    const hits = kb.search({ query, category, limit });
    res.json({ totalEntries: kb.count(), hits });
  });

  app.post('/api/re/kb', async (req, res) => {
    try {
      const kb = getReKnowledgeBase();
      const body = (req.body || {}) as {
        title?: string;
        category?: string;
        tags?: string[];
        source?: string;
        body?: string;
        importDir?: string;
        importUrl?: string;
        importUrls?: string[];
      };
      if (body.importDir) {
        const safeDir = checkSafeRePath(body.importDir);
        if (!safeDir) {
          res.status(400).json({ error: 'importDir invalide.' });
          return;
        }
        const imported = kb.importCorpusDirectory(safeDir, { category: body.category, tags: body.tags });
        res.json({ ...imported, totalEntries: kb.count() });
        return;
      }
      if (typeof body.importUrl === 'string' && body.importUrl.trim()) {
        const imported = await kb.importUrl(body.importUrl, { category: body.category, tags: body.tags });
        res.json({ imported, totalEntries: kb.count() });
        return;
      }
      if (Array.isArray(body.importUrls)) {
        const urls = body.importUrls.map(String).map((u) => u.trim()).filter(Boolean).slice(0, 10);
        if (urls.length === 0) {
          res.status(400).json({ error: 'importUrls vide.' });
          return;
        }
        const imported = [];
        for (const url of urls) {
          try {
            imported.push({ ...(await kb.importUrl(url, { category: body.category, tags: body.tags })) });
          } catch (err) {
            imported.push({ url, error: err instanceof Error ? err.message : String(err) });
          }
        }
        res.json({ imported, totalEntries: kb.count() });
        return;
      }
      if (!body.title || !body.body) {
        res.status(400).json({ error: 'title et body requis.' });
        return;
      }
      const entry = kb.upsertEntry({
        id: '',
        title: String(body.title).slice(0, 140),
        category: String(body.category || 'writeup'),
        tags: Array.isArray(body.tags) ? body.tags.map(String) : ['re'],
        source: String(body.source || 'user-manual'),
        body: String(body.body).slice(0, 4000),
      });
      res.json({ entry, totalEntries: kb.count() });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Erreur RAG KB' });
    }
  });

  app.get('/api/re/eval', (req, res) => {
    const store = getJediStore();
    const onlyVerifiedPoc = req.query.all !== 'true';
    const runs = store.listAuditRuns(200);
    const trajectories = extractTrajectoriesFromRuns(runs, { onlyVerifiedPoc });
    const suiteDir = typeof req.query.suiteDir === 'string' ? checkSafeRePath(req.query.suiteDir) : null;
    const loadedCases = suiteDir ? loadEvalSuiteFromDirectory(suiteDir) : [];
    const cases = loadedCases.length > 0 ? loadedCases : BUILTIN_EVAL_CASES;
    res.json({
      trajectoriesCount: trajectories.length,
      ...evaluateTrajectoriesAgainstSuite(trajectories, cases),
    });
  });

  app.post('/api/re/eval/export', (req, res) => {
    const store = getJediStore();
    const body = (req.body || {}) as { onlyVerifiedPoc?: boolean; limit?: number };
    const out = exportVerifiedTrajectoriesJsonl({
      store,
      limit: Number(body.limit) || 200,
      onlyVerifiedPoc: body.onlyVerifiedPoc !== false,
    });
    res.json({ count: out.count, jsonlPreview: out.jsonl.slice(0, 8000) });
  });

  // Global API error handler (prevents leaking stack traces on malformed JSON or unexpected errors)
  app.use((err: unknown, req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (!req.path.startsWith('/api')) {
      next(err);
      return;
    }
    const status =
      typeof err === 'object' && err !== null && 'status' in err && typeof (err as { status?: unknown }).status === 'number'
        ? (err as { status: number }).status
        : 500;
    const message = err instanceof Error ? err.message : 'Erreur interne du serveur.';
    res.status(status).json({ error: status >= 500 ? 'Erreur interne du serveur.' : message });
  });

  app.get('/', (_req, res) => {
    res.json({
      name: 'Jedi API',
      mode: 'headless',
      client: 'opencode-mcp',
      health: '/api/health',
      securityPolicy: '/api/security/policy',
    });
  });

  app.use((_req, res) => {
    res.status(404).json({
      error: 'Route introuvable. Utilisez OpenCode (serveur MCP Jedi) ou les routes /api/* documentées.',
    });
  });

  const isLoopbackHost =
    HOST === '127.0.0.1' || HOST === 'localhost' || HOST === '::1' || HOST === '[::1]';
  if (!isLoopbackHost && !apiToken) {
    if (process.env.JEDI_ALLOW_INSECURE_BIND === '1') {
      console.warn(
        `[Jedi Security] Serveur exposé sur ${HOST} sans JEDI_API_TOKEN (JEDI_ALLOW_INSECURE_BIND=1).`,
      );
    } else {
      console.error(
        `[Jedi Security] Refus de démarrer sur ${HOST} sans JEDI_API_TOKEN. ` +
          'Utilisez HOST=127.0.0.1, définissez JEDI_API_TOKEN, ou forcez avec JEDI_ALLOW_INSECURE_BIND=1.',
      );
      process.exit(1);
    }
  }

  const runArtifactPrune = () => {
    try {
      const pruned = getJediStore().pruneOrphanArtifacts();
      if (pruned.deletedCount > 0) {
        console.log(
          `[Jedi Storage] ${pruned.deletedCount} artefact(s) orphelin(s) purgé(s) (${pruned.freedBytes} o libérés).`,
        );
      }
    } catch (err) {
      console.warn('[Jedi Storage] Purge des artefacts orphelins ignorée:', err instanceof Error ? err.message : err);
    }
  };
  const pruneTimer = setInterval(runArtifactPrune, 6 * 60 * 60_000);
  pruneTimer.unref();

  const runWorkerReclaim = () => {
    try {
      const reclaimed = getJediStore().reclaimStaleWorkerJobs();
      if (reclaimed > 0) {
        console.log(`[Jedi Workers] ${reclaimed} tâche(s) worker expirée(s) remise(s) en file.`);
      }
    } catch (err) {
      console.warn('[Jedi Workers] Récupération des tâches expirées ignorée:', err instanceof Error ? err.message : err);
    }
  };
  const reclaimTimer = setInterval(runWorkerReclaim, 60_000);
  reclaimTimer.unref();

  const httpServer = app.listen(PORT, HOST, () => {
    console.log(`Jedi server listening on http://${HOST}:${PORT}`);
    setTimeout(runArtifactPrune, 10_000).unref();
  });

  let shuttingDown = false;
  const shutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    clearInterval(pruneTimer);
    clearInterval(reclaimTimer);
    console.log(`[Jedi] Signal ${signal} reçu, fermeture propre...`);
    httpServer.close(() => {
      try {
        getJediStore().close();
      } catch {
        // store may not have been initialized
      }
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 8000).unref();
  };
  process.once('SIGTERM', () => shutdown('SIGTERM'));
  process.once('SIGINT', () => shutdown('SIGINT'));
}

startServer();
