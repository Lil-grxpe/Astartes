import type {
  ArchEdge,
  ArchNode,
  ArchStratum,
  BlastRadiusResult,
  NodeKind,
  NodeMetrics,
  SoftwareProject,
} from '../types/architecture';
import { isCarteJson, parseCarteJson } from './carteAdapter';

/**
 * Computes Tarjan's strongly connected components to detect architectural dependency cycles.
 */
export function detectCycles(nodes: ArchNode[], edges: ArchEdge[]): string[][] {
  const adj = new Map<string, string[]>();
  for (const node of nodes) {
    adj.set(node.id, []);
  }
  for (const edge of edges) {
    if (adj.has(edge.source) && adj.has(edge.target)) {
      adj.get(edge.source)!.push(edge.target);
    }
  }

  let index = 0;
  const indices = new Map<string, number>();
  const lowlink = new Map<string, number>();
  const onStack = new Set<string>();
  const stack: string[] = [];
  const sccs: string[][] = [];

  function strongConnect(v: string) {
    indices.set(v, index);
    lowlink.set(v, index);
    index += 1;
    stack.push(v);
    onStack.add(v);

    for (const w of adj.get(v) ?? []) {
      if (!indices.has(w)) {
        strongConnect(w);
        lowlink.set(v, Math.min(lowlink.get(v)!, lowlink.get(w)!));
      } else if (onStack.has(w)) {
        lowlink.set(v, Math.min(lowlink.get(v)!, indices.get(w)!));
      }
    }

    if (lowlink.get(v) === indices.get(v)) {
      const component: string[] = [];
      while (true) {
        const w = stack.pop()!;
        onStack.delete(w);
        component.push(w);
        if (w === v) break;
      }
      if (component.length > 1) {
        sccs.push(component.reverse());
      } else {
        // Check self-loop
        const selfEdges = adj.get(v) ?? [];
        if (selfEdges.includes(v)) {
          sccs.push(component);
        }
      }
    }
  }

  for (const node of nodes) {
    if (!indices.has(node.id)) {
      strongConnect(node.id);
    }
  }

  return sccs;
}

const CRITICAL_API_REGEX =
  /^(?:VirtualAlloc(?:Ex)?|VirtualProtect(?:Ex)?|WriteProcessMemory|ReadProcessMemory|CreateRemoteThread(?:Ex)?|QueueUserAPC|SetThreadContext|Nt[A-Z][a-zA-Z0-9_]+|Zw[A-Z][a-zA-Z0-9_]+|GetProcAddress|LoadLibrary(?:A|W|ExA|ExW)?|LdrLoadDll|WinExec|ShellExecute(?:A|W|ExA|ExW)?|CreateProcess(?:A|W|AsUserA|AsUserW)?|OpenProcess|Crypt(?:Decrypt|Encrypt|AcquireContext|DeriveKey|ImportKey)|BCrypt[A-Z][a-zA-Z0-9_]+|WSA(?:Startup|Socket|Connect|Send|Recv)|Internet(?:Open|Connect|OpenUrl)|Http(?:OpenRequest|SendRequest)|URLDownloadToFile(?:A|W)?|Reg(?:SetValue|CreateKey|OpenKey)[A-Za-z]*|CreateService(?:A|W)?|StartService(?:A|W)?|CreateNamedPipe(?:A|W)?|IsDebuggerPresent|CheckRemoteDebuggerPresent|GetTickCount64?|QueryPerformanceCounter|mprotect|mmap|ptrace|dlopen|dlsym|execve|execvp|fork|clone|socket|connect|send|recv|prctl|syscall)$/i;

function isCriticalApiName(rawName: string): string | null {
  const clean = rawName
    .replace(/^__imp_/i, '')
    .replace(/^thunk_/i, '')
    .replace(/^plt_?/i, '')
    .replace(/@[0-9]+$/, '')
    .trim();
  if (!clean) return null;
  if (clean.includes('!')) {
    const sym = clean.split('!').pop() || '';
    return CRITICAL_API_REGEX.test(sym) ? sym : null;
  }
  return CRITICAL_API_REGEX.test(clean) ? clean : null;
}

function isBinaryEntrypointNode(node: ArchNode): boolean {
  const n = node.name.trim();
  if (
    n === '_EntryPoint' ||
    n === '_start' ||
    n === 'main' ||
    n === 'wmain' ||
    n === 'WinMain' ||
    n === 'wWinMain' ||
    n === 'DllMain' ||
    n === 'ServiceMain' ||
    n.startsWith('TlsCallback')
  ) {
    return true;
  }
  return false;
}

export function computeNodeMetrics(project: SoftwareProject): Map<string, NodeMetrics> {
  const cycles = detectCycles(project.nodes, project.edges);
  const cyclicNodeIds = new Set<string>();
  for (const comp of cycles) {
    for (const id of comp) {
      cyclicNodeIds.add(id);
    }
  }

  const fanInMap = new Map<string, number>();
  const fanOutMap = new Map<string, number>();
  const outNeighbors = new Map<string, string[]>();
  const nodeById = new Map<string, ArchNode>();

  for (const node of project.nodes) {
    fanInMap.set(node.id, 0);
    fanOutMap.set(node.id, 0);
    outNeighbors.set(node.id, []);
    nodeById.set(node.id, node);
  }

  for (const edge of project.edges) {
    if (fanOutMap.has(edge.source) && fanInMap.has(edge.target)) {
      fanOutMap.set(edge.source, fanOutMap.get(edge.source)! + 1);
      fanInMap.set(edge.target, fanInMap.get(edge.target)! + 1);
      outNeighbors.get(edge.source)!.push(edge.target);
    }
  }

  const isBinary = Boolean(project.carteMeta);
  const oepDepthMap = new Map<string, number>();
  if (isBinary) {
    const queue: string[] = [];
    for (const node of project.nodes) {
      if (isBinaryEntrypointNode(node)) {
        oepDepthMap.set(node.id, 0);
        queue.push(node.id);
      }
    }
    if (queue.length === 0) {
      // Fallback: gateway internal nodes with 0 incoming callers
      for (const node of project.nodes) {
        if (node.kind === 'gateway' && node.carteMeta?.fnType === 'interne') {
          oepDepthMap.set(node.id, 0);
          queue.push(node.id);
        }
      }
    }
    let head = 0;
    while (head < queue.length) {
      const curr = queue[head++];
      const currDepth = oepDepthMap.get(curr) ?? 0;
      for (const next of outNeighbors.get(curr) ?? []) {
        if (!oepDepthMap.has(next)) {
          oepDepthMap.set(next, currDepth + 1);
          queue.push(next);
        }
      }
    }
  }

  const result = new Map<string, NodeMetrics>();
  for (const node of project.nodes) {
    const fanIn = fanInMap.get(node.id) ?? 0;
    const fanOut = fanOutMap.get(node.id) ?? 0;
    const total = fanIn + fanOut;

    let binaryMetrics: NodeMetrics['binaryMetrics'];
    if (isBinary) {
      const criticalApisSet = new Set<string>();
      const selfCrit = isCriticalApiName(node.name);
      if (selfCrit) criticalApisSet.add(selfCrit);
      for (const targetId of outNeighbors.get(node.id) ?? []) {
        const tgt = nodeById.get(targetId);
        if (!tgt) continue;
        const crit = isCriticalApiName(tgt.name);
        if (crit) criticalApisSet.add(crit);
      }
      for (const dynApi of node.carteMeta?.dynamicResolution?.resolvedApis ?? []) {
        const crit = isCriticalApiName(dynApi.apiName);
        if (crit) criticalApisSet.add(crit);
      }

      const criticalApis = [...criticalApisSet];
      const insnCount = Math.max(
        1,
        node.carteMeta?.instructionCount ?? Math.ceil((node.carteMeta?.taille ?? node.loc * 4) / 4)
      );
      const cfgComplexity = Math.max(
        1,
        node.carteMeta?.cfgComplexity ??
          node.complexity ??
          (node.carteMeta?.fnType === 'externe' ? 1 : Math.max(1, Math.min(40, Math.round(fanOut + insnCount / 35))))
      );
      const criticalApiDensity = Number(((criticalApis.length / insnCount) * 100).toFixed(2));

      binaryMetrics = {
        cfgCyclomaticComplexity: cfgComplexity,
        oepCallDepth: oepDepthMap.has(node.id) ? oepDepthMap.get(node.id)! : null,
        criticalApiCount: criticalApis.length,
        criticalApiDensity,
        criticalApis,
      };
    }

    result.set(node.id, {
      nodeId: node.id,
      fanIn,
      fanOut,
      instability: isBinary ? 0 : total === 0 ? 0 : Number((fanOut / total).toFixed(2)),
      inCycle: cyclicNodeIds.has(node.id),
      ...(binaryMetrics ? { binaryMetrics } : {}),
    });
  }

  return result;
}

/**
 * Computes direct or transitive upstream (dependents) and downstream (dependencies) sets.
 */
export function computeBlastRadius(
  project: SoftwareProject,
  originId: string,
  transitive: boolean
): BlastRadiusResult {
  const upstreamIds = new Set<string>();
  const downstreamIds = new Set<string>();
  const edgeIds = new Set<string>();

  if (!project.nodes.some((n) => n.id === originId)) {
    return { originId, upstreamIds, downstreamIds, edgeIds };
  }

  if (!transitive) {
    for (const edge of project.edges) {
      if (edge.source === originId) {
        downstreamIds.add(edge.target);
        edgeIds.add(edge.id);
      }
      if (edge.target === originId) {
        upstreamIds.add(edge.source);
        edgeIds.add(edge.id);
      }
    }
    return { originId, upstreamIds, downstreamIds, edgeIds };
  }

  // BFS downstream (origin -> dependencies)
  const downQueue: string[] = [originId];
  const visitedDown = new Set<string>([originId]);
  while (downQueue.length > 0) {
    const curr = downQueue.shift()!;
    for (const edge of project.edges) {
      if (edge.source === curr) {
        edgeIds.add(edge.id);
        if (!visitedDown.has(edge.target)) {
          visitedDown.add(edge.target);
          downstreamIds.add(edge.target);
          downQueue.push(edge.target);
        }
      }
    }
  }

  // BFS upstream (dependents -> origin)
  const upQueue: string[] = [originId];
  const visitedUp = new Set<string>([originId]);
  while (upQueue.length > 0) {
    const curr = upQueue.shift()!;
    for (const edge of project.edges) {
      if (edge.target === curr) {
        edgeIds.add(edge.id);
        if (!visitedUp.has(edge.source)) {
          visitedUp.add(edge.source);
          upstreamIds.add(edge.source);
          upQueue.push(edge.source);
        }
      }
    }
  }

  return { originId, upstreamIds, downstreamIds, edgeIds };
}

interface InferredLayer {
  id: string;
  label: string;
  order: number;
  kind: NodeKind;
  description: string;
}

function inferLayerFromPath(filePath: string): InferredLayer {
  const lower = filePath.toLowerCase();
  if (/(api|gateway|routes|controllers|pages|views|components|ui|app)/.test(lower)) {
    return {
      id: 'stratum-interface',
      label: 'Interface & Passerelle',
      order: 0,
      kind: 'gateway',
      description: 'Points d’entrée, routage et surfaces d’interaction.',
    };
  }
  if (/(service|domain|usecase|engine|workflow|worker|core)/.test(lower)) {
    return {
      id: 'stratum-domain',
      label: 'Logique & Services',
      order: 1,
      kind: 'service',
      description: 'Orchestration métier, règles et traitements centraux.',
    };
  }
  if (/(db|data|store|repo|model|schema|cache|storage|prisma|sql)/.test(lower)) {
    return {
      id: 'stratum-data',
      label: 'Persistance & Données',
      order: 2,
      kind: 'storage',
      description: 'Modèles de données, dépôts et moteurs de stockage.',
    };
  }
  return {
    id: 'stratum-foundation',
    label: 'Noyau & Utilitaires',
    order: 3,
    kind: 'utility',
    description: 'Fondations transverses, helpers et primitives partagées.',
  };
}

function formatModuleName(filePath: string): string {
  const clean = filePath.replace(/\\/g, '/').split('/').pop() || filePath;
  return clean.replace(/\.(tsx?|jsx?|py|go|rs|java)$/i, '') || clean;
}

function extractRelativeImports(content: string): string[] {
  const results: string[] = [];
  const esmRegex = /(?:import|export)\s+(?:[\s\S]*?\s+from\s+)?['"]([^'"]+)['"]/g;
  const cjsRegex = /require\(\s*['"]([^'"]+)['"]\s*\)/g;
  const pyRegex = /^\s*from\s+(\.{1,2}[a-zA-Z0-9_.]*)\s+import/gm;

  let match: RegExpExecArray | null;
  while ((match = esmRegex.exec(content)) !== null) {
    if (match[1].startsWith('.') || match[1].startsWith('@/')) {
      results.push(match[1]);
    }
  }
  while ((match = cjsRegex.exec(content)) !== null) {
    if (match[1].startsWith('.')) {
      results.push(match[1]);
    }
  }
  while ((match = pyRegex.exec(content)) !== null) {
    results.push(match[1]);
  }
  return results;
}

function extractExports(content: string): string[] {
  const exportsSet = new Set<string>();
  const regex =
    /export\s+(?:default\s+)?(?:async\s+)?(?:function|const|let|class|interface|type|enum)\s+([A-Za-z0-9_]+)/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(content)) !== null) {
    exportsSet.add(match[1]);
  }
  return Array.from(exportsSet);
}

function resolveImportPath(sourcePath: string, importSpec: string, allPaths: string[]): string | null {
  const normalizedAll = allPaths.map((p) => p.replace(/\\/g, '/'));
  let candidateBase = '';

  if (importSpec.startsWith('@/')) {
    candidateBase = importSpec.slice(2);
  } else if (importSpec.startsWith('.')) {
    const sourceParts = sourcePath.replace(/\\/g, '/').split('/');
    sourceParts.pop();
    for (const seg of importSpec.split('/')) {
      if (seg === '.' || seg === '') continue;
      if (seg === '..') {
        sourceParts.pop();
      } else {
        sourceParts.push(seg);
      }
    }
    candidateBase = sourceParts.join('/');
  } else {
    return null;
  }

  const strippedBase = candidateBase.replace(/\.(tsx?|jsx?|py|go|rs|java|cs|c|cpp|h|hpp)$/i, '');
  const match = normalizedAll.find((p) => {
    const pNoExt = p.replace(/\.(tsx?|jsx?|py|go|rs|java|cs|c|cpp|h|hpp)$/i, '');
    return (
      p === candidateBase ||
      pNoExt === strippedBase ||
      pNoExt === `${strippedBase}/index` ||
      p.endsWith(`/${candidateBase}`) ||
      pNoExt.endsWith(`/${strippedBase}`)
    );
  });

  return match ?? null;
}

/**
 * Analyzes uploaded source files into a full SoftwareProject (no artificial file truncation).
 */
export function parseProjectFromFiles(
  projectName: string,
  files: Array<{ path: string; content: string }>
): SoftwareProject {
  const carteJsonFile = files.find((f) => /\.json$/i.test(f.path));
  if (carteJsonFile) {
    try {
      const parsedJson = JSON.parse(carteJsonFile.content);
      if (isCarteJson(parsedJson)) {
        return parseCarteJson(parsedJson, projectName.trim() || undefined);
      }
    } catch {
      // Fall through if invalid JSON
    }
  }

  const validFiles = files
    .filter((f) => /\.(tsx?|jsx?|py|go|rs|java|cs|c|cc|cpp|h|hpp)$/i.test(f.path))
    .filter((f) => !/(node_modules|dist|\.git|\.next|build)\//i.test(f.path));

  if (validFiles.length === 0) {
    throw new Error(
      'Aucun fichier pris en charge (.ts, .tsx, .js, .jsx, .py, .go, .rs, .c, .cpp, .java, .cs ou carte.json).'
    );
  }

  const normalizedPaths = validFiles.map((f) => f.path.replace(/\\/g, '/'));
  const pathToId = new Map<string, string>();
  normalizedPaths.forEach((p, idx) => {
    pathToId.set(p, `mod-${idx + 1}`);
  });

  const strataMap = new Map<string, ArchStratum>();
  const nodes: ArchNode[] = [];
  const edges: ArchEdge[] = [];
  const seenEdges = new Set<string>();

  validFiles.forEach((file, idx) => {
    const normPath = normalizedPaths[idx];
    const layer = inferLayerFromPath(normPath);
    if (!strataMap.has(layer.id)) {
      strataMap.set(layer.id, {
        id: layer.id,
        label: layer.label,
        order: layer.order,
        description: layer.description,
      });
    }

    const lines = file.content.split(/\r?\n/).length;
    const exportsList = extractExports(file.content);
    const id = pathToId.get(normPath)!;

    nodes.push({
      id,
      name: formatModuleName(normPath),
      path: normPath,
      stratumId: layer.id,
      kind: layer.kind,
      loc: Math.max(12, lines),
      exports: exportsList.length > 0 ? exportsList : [formatModuleName(normPath)],
      summary: `Module extrait de ${normPath} (${lines} lignes).`,
    });

    const imports = extractRelativeImports(file.content);
    for (const imp of imports) {
      const resolved = resolveImportPath(normPath, imp, normalizedPaths);
      if (resolved && resolved !== normPath) {
        const targetId = pathToId.get(resolved)!;
        const edgeKey = `${id}->${targetId}`;
        if (!seenEdges.has(edgeKey)) {
          seenEdges.add(edgeKey);
          edges.push({
            id: `edge-${edges.length + 1}`,
            source: id,
            target: targetId,
            kind: 'import',
            weight: 1,
          });
        }
      }
    }
  });

  const strata = Array.from(strataMap.values()).sort((a, b) => a.order - b.order);

  return {
    id: `custom-${Date.now()}`,
    name: projectName.trim() || 'Architecture importée',
    language: 'Multi-langage',
    description: `Cartographie générée à partir de ${nodes.length} modules et ${edges.length} dépendances statiques.`,
    strata,
    nodes,
    edges,
    createdAt: new Date().toISOString(),
    isCustom: true,
  };
}

/**
 * Parses a pasted architectural DSL (`moduleA -> moduleB, moduleC`) or JSON project manifest.
 */
export function parseProjectFromText(projectName: string, rawInput: string): SoftwareProject {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error('Veuillez coller une structure de modules ou des dépendances.');
  }

  // Try JSON format first if it looks like JSON
  if (trimmed.startsWith('{')) {
    const parsedRaw = JSON.parse(trimmed) as unknown;
    if (isCarteJson(parsedRaw)) {
      return parseCarteJson(parsedRaw, projectName.trim() || undefined);
    }
    const parsed = parsedRaw as Partial<SoftwareProject>;
    if (Array.isArray(parsed.nodes) && parsed.nodes.length > 0) {
      const strata: ArchStratum[] = Array.isArray(parsed.strata) && parsed.strata.length > 0
        ? parsed.strata
        : [
            {
              id: 'stratum-default',
              label: 'Architecture Générale',
              order: 0,
              description: 'Strate importée depuis manifeste JSON.',
            },
          ];
      return {
        id: `custom-${Date.now()}`,
        name: projectName.trim() || parsed.name || 'Projet JSON',
        language: parsed.language || 'JSON',
        description: parsed.description || 'Architecture importée depuis JSON.',
        strata,
        nodes: parsed.nodes,
        edges: Array.isArray(parsed.edges) ? parsed.edges : [],
        createdAt: new Date().toISOString(),
        isCustom: true,
      };
    }
  }

  // Parse DSL lines: "src/api/auth.ts -> src/services/token.ts, src/db/users.ts"
  const lines = trimmed
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#') && !l.startsWith('//'));

  const moduleSet = new Map<string, string>();
  const rawEdges: Array<{ source: string; target: string }> = [];

  const ensureModule = (rawPath: string) => {
    const clean = rawPath.trim();
    if (!clean) return '';
    if (!moduleSet.has(clean)) {
      moduleSet.set(clean, `mod-${moduleSet.size + 1}`);
    }
    return clean;
  };

  for (const line of lines) {
    const arrowSplit = line.split(/->|=>/);
    if (arrowSplit.length >= 2) {
      const src = ensureModule(arrowSplit[0]);
      const targets = arrowSplit[1]
        .split(/[,;]/)
        .map((t) => t.trim())
        .filter(Boolean);
      for (const t of targets) {
        const tgt = ensureModule(t);
        if (src && tgt && src !== tgt) {
          rawEdges.push({ source: src, target: tgt });
        }
      }
    } else {
      ensureModule(line);
    }
  }

  if (moduleSet.size === 0) {
    throw new Error('Aucun module valide détecté. Utilisez le format "moduleA -> moduleB".');
  }

  const strataMap = new Map<string, ArchStratum>();
  const nodes: ArchNode[] = [];

  for (const [modPath, id] of moduleSet.entries()) {
    const layer = inferLayerFromPath(modPath);
    if (!strataMap.has(layer.id)) {
      strataMap.set(layer.id, {
        id: layer.id,
        label: layer.label,
        order: layer.order,
        description: layer.description,
      });
    }
    const locHash = modPath.split('').reduce((acc, ch) => acc + ch.charCodeAt(0), 0);
    nodes.push({
      id,
      name: formatModuleName(modPath),
      path: modPath,
      stratumId: layer.id,
      kind: layer.kind,
      loc: 80 + (locHash % 380),
      exports: [formatModuleName(modPath)],
      summary: `Module déclaré (${modPath}).`,
    });
  }

  const seenEdges = new Set<string>();
  const edges: ArchEdge[] = [];
  for (const rel of rawEdges) {
    const srcId = moduleSet.get(rel.source)!;
    const tgtId = moduleSet.get(rel.target)!;
    const key = `${srcId}->${tgtId}`;
    if (!seenEdges.has(key)) {
      seenEdges.add(key);
      edges.push({
        id: `edge-${edges.length + 1}`,
        source: srcId,
        target: tgtId,
        kind: 'import',
        weight: 1,
      });
    }
  }

  const strata = Array.from(strataMap.values()).sort((a, b) => a.order - b.order);

  return {
    id: `custom-${Date.now()}`,
    name: projectName.trim() || 'Cartographie personnalisée',
    language: 'Analyse textuelle',
    description: `Graphe analysé : ${nodes.length} modules et ${edges.length} liaisons structurelles.`,
    strata,
    nodes,
    edges,
    createdAt: new Date().toISOString(),
    isCustom: true,
  };
}
