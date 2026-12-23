import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { Express, Request, Response } from 'express';
import { analyzeCvesPostSlice } from './cveAnalyzer.ts';
import { buildDisplayGraph, pageDisplayGraph } from './atlasDisplayGraph.ts';
import {
  checkFirecrawlHealth,
  getFirecrawlConfig,
  redactFirecrawlConfig,
  runDeepWebResearch,
  saveFirecrawlConfig,
} from './deepWebResearch.ts';
import { generateAuditDiagrams } from './diagramGenerator.ts';
import { analyzeSourceCodebaseComplete } from './sourceEngine.ts';
import { getJediStore } from './storage.ts';
import { cartographBinaryFromDisk } from './streamingBinaryCartographer.ts';
import { clampEmulateSteps } from './securityPolicy.ts';
import { probeWebRoutesInSandbox } from './webApiSandbox.ts';
import type { AuditRunResult, SupportedLanguage } from '../src/types/audit.ts';
import { reconstructMemoryDumpPe, unpackAndAnalyzeBinary } from '../src/utils/binaryUnpacker.ts';
import { isCarteJson, parseCarteJson } from '../src/utils/carteAdapter.ts';
import { parseProjectFromText } from '../src/utils/codebaseAnalyzer.ts';
import {
  emulateFunctionInSandbox,
  extractMachineBytesFromDisassembly,
} from '../src/utils/cpuEmulator.ts';
import {
  correlateDynamicTraceWithProject,
  type DynamicTraceFormat,
} from '../src/utils/dynamicTraceCorrelator.ts';
import {
  applySymbolsToProject,
  parsePdbMsfSymbols,
  parseTextSymbolFile,
} from '../src/utils/symbolParser.ts';

function collectCodeByNodeIdFromStorage(
  store: ReturnType<typeof getJediStore>,
  projectId: string,
  nodeIds: string[],
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const id of nodeIds) {
    const code = store.getAtlasNodeCode(projectId, id);
    if (code !== null) {
      out[id] = code;
    }
  }
  return out;
}

function safeDecodeUriComponent(raw: string): { ok: true; value: string } | { ok: false } {
  try {
    return { ok: true, value: decodeURIComponent(raw) };
  } catch {
    return { ok: false };
  }
}

function getMaxUnpackBytes(): number {
  const rawMb = Number(process.env.JEDI_MAX_UNPACK_MB);
  const clampedMb =
    Number.isFinite(rawMb) && rawMb > 0 ? Math.min(Math.max(Math.floor(rawMb), 1), 512) : 128;
  return clampedMb * 1024 * 1024;
}

export function registerAtlasAndResearchRoutes(app: Express): void {
  const store = getJediStore();

  // Alias /api/audits -> /api/runs so client & legacy callers both work seamlessly
  app.get('/api/audits', (req: Request, res: Response) => {
    const limit = Number(req.query.limit) || 50;
    res.json({
      audits: store.listAuditRuns(limit),
      stats: store.getStorageStats(),
    });
  });

  // --- Atlas Workspaces (SQLite WAL + Streaming Disque) ---

  app.get('/api/atlas/projects', (req: Request, res: Response) => {
    const limit = Number(req.query.limit) || 50;
    res.json({ projects: store.listAtlasProjectSummaries(limit) });
  });

  app.get('/api/atlas/projects/:id', (req: Request, res: Response) => {
    const proj = store.getAtlasProject(String(req.params.id));
    if (!proj) {
      res.status(404).json({ error: 'Projet Atlas introuvable.' });
      return;
    }
    res.json({ project: proj });
  });

  // Graphe d'affichage complet par pages (LOD côté desktop).
  app.get('/api/atlas/projects/:id/graph', (req: Request, res: Response) => {
    const projectId = String(req.params.id);
    let graph = store.getAtlasDisplayGraph(projectId);
    if (!graph) {
      const project = store.getAtlasProject(projectId);
      if (!project) {
        res.status(404).json({ error: 'Projet Atlas introuvable.' });
        return;
      }
      // Projet importé avant la mise en cache : reconstruit depuis la vue compacte.
      graph = buildDisplayGraph(project);
    }
    res.json(pageDisplayGraph(graph, req.query.offset, req.query.limit));
  });

  app.delete('/api/atlas/projects/:id', (req: Request, res: Response) => {
    res.json({ deleted: store.deleteAtlasProject(String(req.params.id)) });
  });

  app.get('/api/atlas/projects/:id/code/:nodeId', (req: Request, res: Response) => {
    const projectId = String(req.params.id);
    const decoded = safeDecodeUriComponent(String(req.params.nodeId ?? ''));
    if (!decoded.ok || !decoded.value) {
      res.status(400).json({ error: 'Identifiant de nœud invalide.' });
      return;
    }
    const code = store.getAtlasNodeCode(projectId, decoded.value);
    if (code === null) {
      res.status(404).json({ error: 'Code source/désassemblage introuvable pour ce nœud.' });
      return;
    }
    res.json({ code });
  });

  // Compatibilité directe avec ModuleDetailView.tsx
  app.get('/api/storage/projects/:id/node/:nodeId/code', (req: Request, res: Response) => {
    const projectId = String(req.params.id ?? '');
    const decoded = safeDecodeUriComponent(String(req.params.nodeId ?? ''));
    if (!decoded.ok) {
      res.status(400).json({ error: 'Identifiant de nœud invalide.' });
      return;
    }
    const nodeId = decoded.value.trim();
    if (!nodeId || nodeId.length > 200) {
      res.status(400).json({ error: 'Identifiant de nœud invalide.' });
      return;
    }

    const storedCode = store.getAtlasNodeCode(projectId, nodeId);
    const project = store.getAtlasProject(projectId);
    const node = project?.nodes.find((n) => n.id === nodeId) ?? null;

    if (storedCode !== null) {
      res.json({
        available: true,
        nodeId,
        language: node?.codeLanguage ?? (node?.carteMeta ? 'x86asm' : 'typescript'),
        lineCount: storedCode.split(/\r?\n/).length,
        charCount: storedCode.length,
        code: storedCode,
      });
      return;
    }

    res.json({
      available: false,
      nodeId,
      language: node?.codeLanguage ?? 'text',
      lineCount: 0,
      charCount: 0,
      code: '',
      reason:
        'Aucun code source ou désassemblage brut attaché à ce nœud (projet importé uniquement par graphe/DSL ou carte.json).',
    });
  });

  app.get('/api/atlas/projects/:id/all-code', (req: Request, res: Response) => {
    const projectId = String(req.params.id);
    res.json({ code: store.getAllAtlasProjectCode(projectId) });
  });

  app.post('/api/atlas/projects/:id/renames', (req: Request, res: Response) => {
    const projectId = String(req.params.id ?? '');
    if (!store.getAtlasProject(projectId)) {
      res.status(404).json({ error: 'Projet Atlas introuvable.' });
      return;
    }
    const body = (req.body || {}) as {
      renames?: Array<{
        nodeId?: unknown;
        suggestedName?: unknown;
        confidence?: unknown;
        rationale?: unknown;
        roleTag?: unknown;
      }>;
    };
    if (!Array.isArray(body.renames)) {
      res.status(400).json({ error: 'Liste renames manquante ou invalide.' });
      return;
    }
    if (body.renames.length > 500) {
      res.status(413).json({ error: 'Trop de renommages dans un seul lot (limite : 500).' });
      return;
    }
    const cleaned = body.renames
      .map((item) => {
        const nodeId = typeof item?.nodeId === 'string' ? item.nodeId.trim().slice(0, 200) : '';
        const suggestedName =
          typeof item?.suggestedName === 'string' ? item.suggestedName.trim().slice(0, 120) : '';
        const rationale =
          typeof item?.rationale === 'string' ? item.rationale.trim().slice(0, 500) : '';
        const roleTag =
          typeof item?.roleTag === 'string' && item.roleTag.trim()
            ? item.roleTag.trim().slice(0, 60)
            : undefined;
        const confidence: 'haute' | 'moyenne' | 'faible' =
          item?.confidence === 'haute' || item?.confidence === 'moyenne' || item?.confidence === 'faible'
            ? item.confidence
            : 'moyenne';
        return { nodeId, suggestedName, confidence, rationale, roleTag };
      })
      .filter((item) => item.nodeId.length > 0 && item.suggestedName.length > 0);

    store.saveAtlasAiRenames(projectId, cleaned);
    res.json({ ok: true, saved: cleaned.length });
  });

  app.delete('/api/atlas/projects/:id/renames', (req: Request, res: Response) => {
    store.clearAtlasAiRenames(String(req.params.id));
    res.json({ ok: true });
  });

  // Émulation CPU isolée d'une fonction binaire (bac à sable RAM virtuelle bornée)
  app.post('/api/projects/:id/emulate-function', (req: Request, res: Response) => {
    try {
      const projectId = String(req.params.id ?? '');
      const project = store.getAtlasProject(projectId);
      if (!project) {
        res.status(404).json({ error: 'Projet Atlas introuvable.' });
        return;
      }

      const body = (req.body ?? {}) as { nodeId?: string; maxSteps?: number };
      const nodeId = typeof body.nodeId === 'string' ? body.nodeId.trim() : '';
      if (!nodeId) {
        res.status(400).json({ error: 'Identifiant de fonction manquant (nodeId).' });
        return;
      }

      const nodeIdx = project.nodes.findIndex((n) => n.id === nodeId);
      if (nodeIdx < 0) {
        res.status(404).json({ error: 'Fonction introuvable dans ce projet.' });
        return;
      }

      const node = project.nodes[nodeIdx];
      const listing = store.getAtlasNodeCode(project.id, node.id);
      if (!listing) {
        res.status(400).json({
          error: 'Aucun désassemblage brut stocké pour cette fonction (impossible d’émuler).',
        });
        return;
      }

      const { bytes, startVa, is64 } = extractMachineBytesFromDisassembly(listing);
      if (bytes.length === 0) {
        res.status(400).json({
          error: 'Aucun octet exécutable x86/x64 détecté dans le listing de cette fonction.',
        });
        return;
      }

      const isArch64 =
        is64 ||
        Boolean(project.carteMeta?.binaire.machine?.includes('64')) ||
        Boolean(project.carteMeta?.peDetails?.isPe64) ||
        Boolean(project.carteMeta?.elfDetails?.isElf64);

      const emulation = emulateFunctionInSandbox(bytes, startVa, isArch64, {
        maxSteps: clampEmulateSteps(body.maxSteps ?? 2500),
      });

      const updatedNodes = [...project.nodes];
      const targetNode = { ...node };
      if (targetNode.carteMeta) {
        const prevStrings = targetNode.carteMeta.dynamicResolution?.resolvedStrings ?? [];
        const mergedStrings = [...new Set([...prevStrings, ...emulation.resolvedStrings])].slice(0, 40);
        const prevApis = targetNode.carteMeta.dynamicResolution?.resolvedApis ?? [];
        const apiMap = new Map(prevApis.map((a) => [a.hash, a]));
        for (const a of emulation.resolvedApis) {
          apiMap.set(a.hash, { hash: a.hash, apiName: a.apiName, dll: a.dll });
        }
        targetNode.carteMeta = {
          ...targetNode.carteMeta,
          dynamicResolution: {
            resolvedStrings: mergedStrings,
            resolvedApis: [...apiMap.values()],
            lastEmulatedAt: new Date().toISOString(),
            stepsExecuted: emulation.stepsExecuted,
          },
        };
      }
      updatedNodes[nodeIdx] = targetNode;
      const stored = store.saveAtlasProject({ ...project, nodes: updatedNodes }, undefined, {
        preserveDisplayGraph: true,
      });
      res.json({
        project: stored,
        node: targetNode,
        emulation,
      });
    } catch (err) {
      res.status(400).json({
        error:
          err instanceof Error
            ? err.message
            : 'Erreur lors de l’émulation CPU isolée de la fonction.',
      });
    }
  });

  // Import de symboles externes (.pdb MSF 7.0, MSVC .map, nm/objdump, JSON)
  app.post('/api/projects/:id/symbols/import', (req: Request, res: Response) => {
    try {
      const projectId = String(req.params.id ?? '');
      const project = store.getAtlasProject(projectId);
      if (!project) {
        res.status(404).json({ error: 'Projet Atlas introuvable.' });
        return;
      }
      if (!project.carteMeta) {
        res.status(400).json({
          error: 'L’import de symboles (.pdb, .map, nm, JSON) requiert un projet binaire.',
        });
        return;
      }

      const body = (req.body ?? {}) as {
        rawText?: string;
        pdbBase64?: string;
        fileName?: string;
      };

      const imageBase = project.carteMeta.binaire.imageBase ?? '0x0';
      const baseNum = Number.parseInt(imageBase, 16);
      const sectionRvas: number[] = project.carteMeta.peDetails
        ? project.carteMeta.peDetails.sections
            .map((s) => Number.parseInt(s.virtualAddress, 16) - (Number.isFinite(baseNum) ? baseNum : 0))
            .filter((v) => Number.isFinite(v) && v >= 0)
        : project.carteMeta.elfDetails
          ? project.carteMeta.elfDetails.sections
              .map((s) => s.virtualAddress - (Number.isFinite(baseNum) ? baseNum : 0))
              .filter((v) => Number.isFinite(v) && v >= 0)
          : [];

      let format: 'pdb_msf' | 'msvc_map' | 'nm_sym' | 'json' = 'nm_sym';
      let entries = [] as ReturnType<typeof parsePdbMsfSymbols>;

      if (typeof body.pdbBase64 === 'string' && body.pdbBase64.trim()) {
        const rawBuf = Buffer.from(body.pdbBase64, 'base64');
        const bytes = new Uint8Array(rawBuf.buffer, rawBuf.byteOffset, rawBuf.byteLength);
        entries = parsePdbMsfSymbols(bytes, imageBase, sectionRvas);
        format = 'pdb_msf';
      } else if (typeof body.rawText === 'string' && body.rawText.trim()) {
        const parsed = parseTextSymbolFile(body.rawText, imageBase);
        format = parsed.format;
        entries = parsed.entries;
      } else {
        res.status(400).json({
          error: 'Aucun symbole fourni (.pdb Base64 ou texte .map/nm/JSON).',
        });
        return;
      }

      if (entries.length === 0) {
        res.status(400).json({
          error:
            'Aucun symbole valide extrait (formats acceptés : PDB MSF 7.0, MSVC .map, nm/objdump ou JSON).',
        });
        return;
      }

      const applied = applySymbolsToProject(project, entries, format);
      const stored = store.saveAtlasProject(applied.updatedProject, undefined, {
        preserveDisplayGraph: true,
      });
      res.json({
        project: stored,
        summary: {
          format: applied.format,
          totalParsed: applied.totalParsed,
          matchedCount: applied.matchedCount,
        },
      });
    } catch (err) {
      res.status(400).json({
        error:
          err instanceof Error
            ? err.message
            : 'Erreur lors de l’application des symboles externes.',
      });
    }
  });

  // Corrélation de traces dynamiques (Frida, x64dbg, ProcMon, ETW) + ASLR rebasing
  app.post('/api/projects/:id/traces/import', (req: Request, res: Response) => {
    try {
      const projectId = String(req.params.id ?? '');
      const project = store.getAtlasProject(projectId);
      if (!project) {
        res.status(404).json({ error: 'Projet Atlas introuvable.' });
        return;
      }
      if (!project.carteMeta) {
        res.status(400).json({
          error:
            'L’import de traces dynamiques (ETW/Frida/ProcMon/x64dbg) requiert un projet binaire.',
        });
        return;
      }

      const body = (req.body ?? {}) as {
        traceName?: string;
        format?: DynamicTraceFormat;
        rawTrace?: string;
        runtimeBaseVa?: string;
      };
      if (typeof body.rawTrace !== 'string' || !body.rawTrace.trim()) {
        res.status(400).json({ error: 'Contenu de trace dynamique manquant (rawTrace).' });
        return;
      }
      if (body.rawTrace.length > 60 * 1024 * 1024) {
        res.status(413).json({ error: 'Trace dynamique trop volumineuse (limite : 60 Mo).' });
        return;
      }

      const traceName =
        typeof body.traceName === 'string' && body.traceName.trim()
          ? body.traceName.trim()
          : 'trace-dynamique';
      const format =
        body.format === 'frida' ||
        body.format === 'x64dbg' ||
        body.format === 'procmon' ||
        body.format === 'etw'
          ? body.format
          : 'auto';
      const runtimeBaseVa =
        typeof body.runtimeBaseVa === 'string' && body.runtimeBaseVa.trim()
          ? body.runtimeBaseVa.trim()
          : undefined;

      const report = correlateDynamicTraceWithProject(project, body.rawTrace, traceName, format, {
        runtimeBaseVa,
      });
      const existingCodes = collectCodeByNodeIdFromStorage(
        store,
        project.id,
        project.nodes.map((n) => n.id),
      );
      const stored = store.saveAtlasProject(report.updatedProject, existingCodes, {
        preserveDisplayGraph: true,
      });

      res.json({
        project: stored,
        correlation: {
          format: report.format,
          totalEvents: report.totalEvents,
          confirmedStaticEdges: report.confirmedStaticEdges,
          dynamicOnlyEdges: report.dynamicOnlyEdges,
          unreachedStaticEdges: report.unreachedStaticEdges,
          indirectSitesResolved: report.indirectSitesResolved,
          observedApis: report.observedApis.slice(0, 60),
          aslrRebased: report.aslrRebased,
          rebasedDeltaHex: report.rebasedDeltaHex,
        },
      });
    } catch (err) {
      res.status(400).json({
        error:
          err instanceof Error
            ? err.message
            : 'Erreur lors de la corrélation de trace dynamique.',
      });
    }
  });

  // Streaming binary upload + cartographie universelle (ELF, PE, Mach-O, WASM, APK/JAR/DEX, RAW)
  app.post('/api/atlas/upload-binary', async (req: Request, res: Response) => {
    const rawName = String(req.headers['x-jedi-filename'] ?? req.query.fileName ?? 'target.bin');
    let rawProjectName: string | undefined;
    if (req.headers['x-jedi-project']) {
      const decoded = safeDecodeUriComponent(String(req.headers['x-jedi-project']));
      if (!decoded.ok) {
        res.status(400).json({ error: 'En-tête x-jedi-project invalide (encodage URI malformé).' });
        return;
      }
      rawProjectName = decoded.value;
    } else if (typeof req.query.projectName === 'string') {
      rawProjectName = req.query.projectName;
    }

    try {
      const artifact = await store.saveBinaryArtifactFromStream(req, rawName);
      const carto = await cartographBinaryFromDisk({
        diskPath: artifact.diskPath,
        artifactId: artifact.id,
        fileName: artifact.fileName,
        sha256: artifact.sha256,
        sizeBytes: artifact.sizeBytes,
        projectName: rawProjectName,
      });

      const saved = store.saveAtlasProject(carto.project, carto.codeByNodeId);
      res.json({
        project: saved,
        artifactId: artifact.id,
        format: carto.format,
        sha256: carto.sha256,
        streamedFromDisk: carto.streamedFromDisk,
      });
    } catch (err: unknown) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Échec de la cartographie binaire en streaming.',
      });
    }
  });

  // Dépacking hors-ligne en flux disque (UPX/MPRESS/ASPack/FSG/PECompact/MEW/NsPack/Petite)
  app.post('/api/atlas/unpack', async (req: Request, res: Response) => {
    const rawName = String(req.headers['x-jedi-filename'] ?? req.query.fileName ?? 'packed_target.bin');
    let rawProjectName: string | undefined;
    if (req.headers['x-jedi-project']) {
      const decoded = safeDecodeUriComponent(String(req.headers['x-jedi-project']));
      if (!decoded.ok) {
        res.status(400).json({ error: 'En-tête x-jedi-project invalide (encodage URI malformé).' });
        return;
      }
      rawProjectName = decoded.value;
    } else if (typeof req.query.projectName === 'string') {
      rawProjectName = req.query.projectName;
    }

    try {
      const artifact = await store.saveBinaryArtifactFromStream(req, rawName);
      const maxUnpackBytes = getMaxUnpackBytes();
      const diskSize = fs.statSync(artifact.diskPath).size;
      if (artifact.sizeBytes > maxUnpackBytes || diskSize > maxUnpackBytes) {
        res.status(413).json({
          error: `Binaire trop volumineux pour le dépacking en mémoire (${Math.round(Math.max(artifact.sizeBytes, diskSize) / (1024 * 1024))} Mo > limite ${Math.round(maxUnpackBytes / (1024 * 1024))} Mo).`,
        });
        return;
      }
      const rawBuf = fs.readFileSync(artifact.diskPath);
      const bytes = new Uint8Array(rawBuf.buffer, rawBuf.byteOffset, rawBuf.byteLength);
      const result = await unpackAndAnalyzeBinary(bytes, artifact.fileName);
      if (rawProjectName) {
        result.project.name = rawProjectName;
      }
      result.project.binaryArtifactId = artifact.id;
      const saved = store.saveAtlasProject(result.project, result.codeByNodeId);
      res.json({
        project: saved,
        artifactId: artifact.id,
        unpack: {
          packerName: result.packerName,
          method: result.method,
          originalSize: result.originalSize,
          unpackedSize: result.unpackedSize,
          notes: result.notes,
        },
      });
    } catch (err: unknown) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Échec du dépacking hors-ligne.',
      });
    }
  });

  // Reconstruction de dump mémoire PE (OEP + réalignement sections + IAT Scylla)
  app.post('/api/atlas/memory-dump', (req: Request, res: Response) => {
    try {
      const body = (req.body ?? {}) as {
        fileName?: string;
        projectName?: string;
        dataBase64?: string;
        oepRva?: string;
        oepRvaHex?: string;
        iatText?: string;
      };
      if (typeof body.dataBase64 !== 'string' || !body.dataBase64.trim()) {
        res.status(400).json({ error: 'Image dump mémoire manquante (dataBase64).' });
        return;
      }

      const cleanB64 = body.dataBase64.replace(/^data:[^;]+;base64,/, '').trim();
      const rawBuffer = Buffer.from(cleanB64, 'base64');
      if (rawBuffer.length === 0) {
        res.status(400).json({ error: 'Dump mémoire vide.' });
        return;
      }
      if (rawBuffer.length > 150 * 1024 * 1024) {
        res.status(413).json({ error: 'Dump mémoire trop volumineux (limite : 150 Mo).' });
        return;
      }

      const fileName =
        typeof body.fileName === 'string' && body.fileName.trim()
          ? path.basename(body.fileName.trim())
          : 'dump_oep.exe';
      const artifact = store.saveBinaryArtifactFromBuffer(rawBuffer, fileName);
      const sha256Hex = crypto.createHash('sha256').update(rawBuffer).digest('hex');
      const bytes = new Uint8Array(rawBuffer.buffer, rawBuffer.byteOffset, rawBuffer.byteLength);
      const { project, codeByNodeId } = reconstructMemoryDumpPe(bytes, fileName, {
        oepRvaHex: body.oepRvaHex ?? body.oepRva,
        iatText: typeof body.iatText === 'string' ? body.iatText : undefined,
        sha256Hex,
      });
      if (typeof body.projectName === 'string' && body.projectName.trim()) {
        project.name = body.projectName.trim();
      }
      project.binaryArtifactId = artifact.id;
      const saved = store.saveAtlasProject(project, codeByNodeId);
      res.json({
        project: saved,
        artifactId: artifact.id,
        dumpReconstruction: saved.carteMeta?.dumpReconstruction,
      });
    } catch (err) {
      res.status(400).json({
        error:
          err instanceof Error
            ? err.message
            : 'Erreur lors de la reconstruction du dump mémoire PE.',
      });
    }
  });

  // Analyse AST 25 langages + routes Web/OpenAPI + carte.json + DSL textuel
  app.post('/api/atlas/analyze-sources', async (req: Request, res: Response) => {
    const body = (req.body || {}) as {
      projectName?: string;
      files?: Array<{ path: string; content: string }>;
      carteJsonRaw?: string;
      rawText?: string;
      openApiRaw?: string;
      openApiFileName?: string;
    };

    try {
      if (typeof body.carteJsonRaw === 'string' && body.carteJsonRaw.trim()) {
        const parsed = JSON.parse(body.carteJsonRaw);
        if (!isCarteJson(parsed)) {
          res.status(400).json({ error: 'JSON fourni non reconnu comme carte.json valide.' });
          return;
        }
        const project = parseCarteJson(parsed, body.projectName);
        const saved = store.saveAtlasProject(project);
        res.json({ project: saved });
        return;
      }

      if (typeof body.rawText === 'string' && body.rawText.trim()) {
        const trimmed = body.rawText.trim();
        if (trimmed.startsWith('{')) {
          try {
            const parsed = JSON.parse(trimmed);
            if (isCarteJson(parsed)) {
              const project = parseCarteJson(parsed, body.projectName);
              const saved = store.saveAtlasProject(project);
              res.json({ project: saved });
              return;
            }
          } catch {
            // Continue into DSL or OpenAPI text parser
          }
        }
        const project = parseProjectFromText(
          body.projectName?.trim() || 'Architecture analysée',
          body.rawText,
        );
        const saved = store.saveAtlasProject(project);
        res.json({ project: saved });
        return;
      }

      const files = Array.isArray(body.files) ? [...body.files] : [];
      if (typeof body.openApiRaw === 'string' && body.openApiRaw.trim()) {
        const specName = body.openApiFileName?.trim() || 'openapi.json';
        files.push({ path: specName, content: body.openApiRaw });
      }

      if (files.length === 0) {
        res.status(400).json({ error: 'Aucun fichier source ou spécification OpenAPI fourni.' });
        return;
      }

      const out = await analyzeSourceCodebaseComplete(body.projectName || 'Projet importé', files);
      const saved = store.saveAtlasProject(out.project, out.codeByNodeId);
      res.json({ project: saved, stats: out.stats });
    } catch (err: unknown) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Échec de l’analyse AST / Web multi-langages.',
      });
    }
  });

  // --- Firecrawl Local Config & Deep Web Research ---

  app.get('/api/settings/firecrawl', async (_req: Request, res: Response) => {
    try {
      const config = getFirecrawlConfig(store);
      const health = await checkFirecrawlHealth(store);
      res.json({ config: redactFirecrawlConfig(config), health });
    } catch (err: unknown) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Impossible de lire la configuration Firecrawl.',
      });
    }
  });

  app.post('/api/settings/firecrawl', async (req: Request, res: Response) => {
    try {
      const body = (req.body || {}) as { apiUrl?: string; apiKey?: string; enabled?: boolean };
      const config = saveFirecrawlConfig(body, store);
      const health = await checkFirecrawlHealth(store);
      res.json({ config: redactFirecrawlConfig(config), health });
    } catch (err: unknown) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Configuration Firecrawl invalide.' });
    }
  });

  app.post('/api/deepweb/research', async (req: Request, res: Response) => {
    const body = (req.body || {}) as {
      query?: string;
      urls?: string[];
      mapSiteUrl?: string;
      distill?: boolean;
      providerId?: string;
      modelId?: string;
    };
    try {
      const result = await runDeepWebResearch({
        query: body.query,
        urls: body.urls,
        mapSiteUrl: body.mapSiteUrl,
        distill: body.distill,
        providerId: body.providerId,
        modelId: body.modelId,
        store,
      });
      res.json(result);
    } catch (err: unknown) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Échec de la recherche Deep Web.',
      });
    }
  });

  // --- Reconnaissance CVE Post-Analyse (OSV + NVD + Firecrawl) ---

  app.post('/api/cve/analyze', async (req: Request, res: Response) => {
    const body = (req.body || {}) as {
      sourceCode?: string;
      language?: SupportedLanguage;
      targetFunction?: string;
      suspicionNotes?: string;
      importedSymbols?: string[];
      rodataStrings?: string[];
      providerId?: string;
      modelId?: string;
      auditId?: string;
    };

    try {
      const result = await analyzeCvesPostSlice({
        sourceCode: String(body.sourceCode ?? ''),
        language: body.language ?? 'typescript',
        targetFunction: String(body.targetFunction ?? 'cible'),
        suspicionNotes: body.suspicionNotes,
        importedSymbols: body.importedSymbols,
        rodataStrings: body.rodataStrings,
        providerId: body.providerId,
        modelId: body.modelId,
        store,
      });

      if (body.auditId) {
        const existing = store.getAuditRun(body.auditId);
        if (existing) {
          store.saveAuditRun({
            ...existing,
            cveFindings: result.findings,
            cveScanMeta: result.scanMeta,
          });
        }
      }

      res.json(result);
    } catch (err: unknown) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Échec de l’analyse CVE.',
      });
    }
  });

  // --- Génération / rafraîchissement des schémas d'un rapport ---

  app.post('/api/audit/diagrams', (req: Request, res: Response) => {
    try {
      const body = (req.body || {}) as { audit?: Partial<AuditRunResult>; auditId?: string };
      let run: AuditRunResult | null = null;
      if (body.auditId) {
        run = store.getAuditRun(String(body.auditId));
      } else if (body.audit && typeof body.audit === 'object') {
        const candidate = body.audit;
        if (
          typeof candidate.id !== 'string' ||
          !Array.isArray(candidate.bugReports) ||
          !Array.isArray(candidate.testResults)
        ) {
          res.status(400).json({ error: 'Payload audit invalide pour la génération de schémas.' });
          return;
        }
        run = candidate as AuditRunResult;
      }
      if (!run) {
        res.status(404).json({ error: 'Rapport introuvable pour la génération de schémas.' });
        return;
      }
      const diagrams = generateAuditDiagrams(run);
      res.json({ diagrams });
    } catch (err: unknown) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Échec de la génération des schémas.',
      });
    }
  });

  // --- Sondes HTTP réelles en sandbox confiné pour API Web / OpenAPI ---

  app.post('/api/web/probe', async (req: Request, res: Response) => {
    const body = (req.body || {}) as {
      language?: SupportedLanguage;
      sourceCode?: string;
      fileName?: string;
      projectId?: string;
      nodeId?: string;
    };
    try {
      let src = String(body.sourceCode ?? '');
      let lang: SupportedLanguage = body.language ?? 'typescript';
      if (!src.trim() && body.projectId && body.nodeId) {
        const storedCode = store.getAtlasNodeCode(body.projectId, body.nodeId);
        if (storedCode) src = storedCode;
      }
      if (!src.trim()) {
        res.status(400).json({ error: 'Code source serveur ou spécification OpenAPI requis.' });
        return;
      }
      const report = await probeWebRoutesInSandbox({
        language: lang,
        sourceCode: src,
        fileName: body.fileName,
      });
      res.json({
        report: report ?? {
          booted: false,
          framework: 'Aucun',
          routesDiscovered: 0,
          probesExecuted: 0,
          findings: [],
          honestNote: 'Aucune route HTTP (Express/Fastify/Next/FastAPI/OpenAPI) détectée dans ce code.',
        },
      });
    } catch (err: unknown) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Échec des sondes Web en sandbox.',
      });
    }
  });
}
