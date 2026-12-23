import os from 'node:os';
import path from 'node:path';
import type {
  ArchitectureContext,
  AstSliceResult,
  BinaryInspectionSummary,
  GpsQueryTrace,
  SandboxCommandTrace,
  SubagentTaskReport,
  SupportedLanguage,
  ToolResearchReport,
} from '../src/types/audit.ts';
import { sliceProgramAst } from './astSlicer.ts';
import { runPunctualGpsExploration } from './geminiAnalyzer.ts';
import { provisionSandboxTools, runConfinedSandboxCommands } from './sandboxToolchain.ts';
import { researchToolsForTarget } from './toolResearcher.ts';
import { formatPlaybooksForPrompt, selectRePlaybooks, type RePlaybook } from './rePlaybooks.ts';
import { getReKnowledgeBase, type ReKnowledgeHit } from './reKnowledgeBase.ts';

export interface ReSpecialistBriefing {
  playbooks: RePlaybook[];
  knowledgeHits: ReKnowledgeHit[];
  formattedPrompt: string;
}

export interface SubagentDispatchResult {
  focusedArchitecture: ArchitectureContext & {
    totalNodesInFullGraph: number;
    totalEdgesInFullGraph: number;
    sliced: boolean;
  };
  gpsTraces: GpsQueryTrace[];
  binaryInspection?: BinaryInspectionSummary;
  astSlice?: AstSliceResult;
  toolResearch: ToolResearchReport;
  sandboxCommands: SandboxCommandTrace[];
  subagentTasks: SubagentTaskReport[];
  llmSliceCode: string;
  reBriefing: ReSpecialistBriefing;
  llmContextStats: {
    fullArtifactBytes: number;
    sliceSentBytes: number;
    reductionPct: number;
  };
}

/**
 * Orchestre le dispatch vers les sous-agents spécialisés en utilisant le modèle
 * sous-agent choisi indépendamment par l'utilisateur (`subagentProviderId` / `subagentModelId`).
 */
export async function dispatchSubagents(params: {
  runId: string;
  language: SupportedLanguage;
  sourceCode: string;
  fullArchitecture: ArchitectureContext;
  targetFunction: string;
  suspicionNotes: string;
  binaryBuffer?: Buffer;
  binaryPath?: string;
  artifactId?: string;
  binaryFileName?: string;
  subagentProviderId: string;
  subagentModelId: string;
  offlineOnly?: boolean;
  allowToolInstall?: boolean;
}): Promise<SubagentDispatchResult> {
  const subagentTasks: SubagentTaskReport[] = [];

  // Subagent 1: Slice Navigator (GPS JSON + AST / Streaming Binary Slice — NEVER loads full binary into LLM)
  const navStart = Date.now();
  const [{ focusedArchitecture, gpsTraces, binaryInspection }, astSlice] = await Promise.all([
    runPunctualGpsExploration({
      fullArchitecture: params.fullArchitecture,
      targetFunction: params.targetFunction,
      suspicionNotes: params.suspicionNotes,
      binaryBuffer: params.binaryBuffer,
      binaryPath: params.binaryPath,
      artifactId: params.artifactId,
      binaryFileName: params.binaryFileName,
    }),
    params.language !== 'binary'
      ? sliceProgramAst({
          language: params.language,
          sourceCode: params.sourceCode,
          targetFunction: params.targetFunction,
        })
      : Promise.resolve(undefined),
  ]);

  const fullArtifactBytes =
    params.language === 'binary'
      ? binaryInspection?.fileSizeBytes ?? params.binaryBuffer?.length ?? 0
      : Buffer.byteLength(params.sourceCode, 'utf8');

  // Strictly bound what is ever handed to the LLM: ONLY minimalCompilableSlice (source) or targetedSliceAsm (binary)
  const hasAstSlice =
    params.language !== 'binary' &&
    Boolean(astSlice?.found && astSlice.minimalCompilableSlice.trim().length > 0);
  const usedBoundedFallback = params.language !== 'binary' && !hasAstSlice;
  const FALLBACK_MAX_SLICE_CHARS = 4000;
  const llmSliceCode =
    params.language === 'binary'
      ? binaryInspection?.targetedSliceAsm ?? ''
      : hasAstSlice
        ? astSlice!.minimalCompilableSlice
        : params.sourceCode.slice(0, FALLBACK_MAX_SLICE_CHARS);

  const sliceSentBytes = Buffer.byteLength(llmSliceCode, 'utf8');
  const reductionPct =
    fullArtifactBytes > 0
      ? Math.max(0, Math.round((1 - sliceSentBytes / fullArtifactBytes) * 1000) / 10)
      : 0;

  subagentTasks.push({
    id: 'SUB-01',
    role: 'slice-navigator',
    title: 'Découpe GPS JSON & Slice AST/Binaire strict',
    providerId: params.offlineOnly ? 'local-engine' : params.subagentProviderId,
    modelId: params.offlineOnly ? 'jedi-ast-gps-slicer' : params.subagentModelId,
    status: usedBoundedFallback ? 'fallback_local' : 'completed',
    durationMs: Date.now() - navStart,
    summary:
      params.language === 'binary' && binaryInspection
        ? `${binaryInspection.format} (${binaryInspection.fileSizeBytes} o) découpé à ${sliceSentBytes} o (${reductionPct}% économisé) · ${binaryInspection.targetedSliceSymbols.length} symbole(s)`
        : usedBoundedFallback
          ? `Repli borné (AST introuvable/vide) : ${sliceSentBytes}/${fullArtifactBytes} o envoyés au LLM (plafond ${FALLBACK_MAX_SLICE_CHARS} car.)`
          : `Slice AST (${astSlice?.engine || 'fallback'}) : ${sliceSentBytes}/${fullArtifactBytes} o envoyés au LLM (${reductionPct}% réduit) · ${astSlice?.branchPredicates.length ?? 0} prédicat(s)`,
    contextBytesSent: sliceSentBytes,
  });

  // Subagent 2: Tool Researcher (Deep Web Research via Google Search Grounding / Subagent LLM)
  const researchStart = Date.now();
  const toolResearchRaw = await researchToolsForTarget({
    providerId: params.subagentProviderId,
    modelId: params.subagentModelId,
    language: params.language,
    targetFunction: params.targetFunction,
    suspicionNotes: params.suspicionNotes,
    binaryInspection,
    offlineOnly: params.offlineOnly,
  });

  subagentTasks.push({
    id: 'SUB-02',
    role: 'tool-researcher',
    title: 'Recherche Web & Sélection d’outils adaptés au format',
    providerId: toolResearchRaw.providerId,
    modelId: toolResearchRaw.modelId,
    status: toolResearchRaw.usedWebSearch ? 'completed' : 'fallback_local',
    durationMs: Date.now() - researchStart,
    summary: `${toolResearchRaw.targetFormat} · ${toolResearchRaw.recommendedTools.length} outil(s) identifié(s)${toolResearchRaw.usedWebSearch ? ` · ${toolResearchRaw.sources.length} source(s) web` : ' (matrice locale)'}`,
    contextBytesSent: Buffer.byteLength(toolResearchRaw.targetFormat + (params.suspicionNotes || ''), 'utf8'),
  });

  // Subagent 3: Sandbox Operator (Phase 1 isolated tool install + Phase 2 confined inspection commands in CLONE_NEWNET)
  const opStart = Date.now();
  const toolsDir = path.join(os.tmpdir(), 'jedi-sandbox-tools', params.runId);
  const provisionedTools = await provisionSandboxTools({
    toolsDir,
    recommendations: toolResearchRaw.recommendedTools,
    allowNetworkInstall: !params.offlineOnly && (params.allowToolInstall ?? true),
  });

  const toolResearch: ToolResearchReport = {
    ...toolResearchRaw,
    recommendedTools: provisionedTools,
  };

  const sandboxCommands = await runConfinedSandboxCommands({
    language: params.language,
    sourceCode: params.sourceCode,
    binaryPath: params.binaryPath,
    binaryBuffer: params.binaryBuffer,
    binaryFileName: params.binaryFileName,
    toolsDir,
    commands: toolResearch.suggestedCommands.map((c) => ({ cmd: c.cmd, args: c.args })),
    triggeredBy: 'subagent',
    timeoutMs: 5000,
  });

  const okCmds = sandboxCommands.filter((c) => c.exitCode === 0).length;
  subagentTasks.push({
    id: 'SUB-03',
    role: 'sandbox-operator',
    title: 'Provisionnement Phase 1 & Commandes confinées Phase 2',
    providerId: params.offlineOnly ? 'local-engine' : params.subagentProviderId,
    modelId: params.offlineOnly ? 'jedi-linux-sandbox' : params.subagentModelId,
    status: 'completed',
    durationMs: Date.now() - opStart,
    summary: `${provisionedTools.filter((t) => t.installStatus === 'installed' || t.installStatus === 'already_available').length}/${provisionedTools.length} outil(s) prêts · ${okCmds}/${sandboxCommands.length} commande(s) confinée(s) réussie(s) sous CLONE_NEWNET`,
    contextBytesSent: sandboxCommands.reduce((acc, c) => acc + Buffer.byteLength(c.stdout, 'utf8'), 0),
  });

  // Subagent 4: RE Specialist (mission playbooks + cited local FTS5 RAG knowledge, zero context bloat)
  const reStart = Date.now();
  const reQuery = [params.targetFunction, params.suspicionNotes, params.language === 'binary' ? 'binary elf pe' : params.language].filter(Boolean).join(' ');
  const playbooks = selectRePlaybooks(reQuery, 3);
  let knowledgeHits: ReKnowledgeHit[] = [];
  try {
    knowledgeHits = getReKnowledgeBase().search({ query: reQuery, limit: 3 });
  } catch {
    knowledgeHits = [];
  }
  const kbBlock =
    knowledgeHits.length > 0
      ? `\nEXTRAITS RAG RE CITABLES :\n${knowledgeHits.map((h) => `- [${h.source}] ${h.title}: ${h.snippet}`).join('\n')}`
      : '';
  const formattedRePrompt = `${formatPlaybooksForPrompt(playbooks)}${kbBlock}`.trim();

  subagentTasks.push({
    id: 'SUB-04',
    role: 're-specialist',
    title: 'Doctrine RE (Playbooks) & RAG local FTS5',
    providerId: 'local-engine',
    modelId: 'jedi-re-playbooks-fts5',
    status: 'completed',
    durationMs: Date.now() - reStart,
    summary: `${playbooks.length} playbook(s) [${playbooks.map((p) => p.id).join(', ')}] · ${knowledgeHits.length} extrait(s) RAG cité(s)`,
    contextBytesSent: Buffer.byteLength(formattedRePrompt, 'utf8'),
  });

  return {
    focusedArchitecture,
    gpsTraces,
    binaryInspection,
    astSlice,
    toolResearch,
    sandboxCommands,
    subagentTasks,
    llmSliceCode,
    reBriefing: {
      playbooks,
      knowledgeHits,
      formattedPrompt: formattedRePrompt,
    },
    llmContextStats: {
      fullArtifactBytes,
      sliceSentBytes,
      reductionPct,
    },
  };
}
