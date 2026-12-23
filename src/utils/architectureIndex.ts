import type { ArchitectureContext, DependencyEdge, DependencyNode } from '../types/audit';

export interface IndexedArchitecture {
  nodesById: Map<string, DependencyNode>;
  adjOut: Map<string, DependencyEdge[]>;
  adjIn: Map<string, DependencyEdge[]>;
  totalNodes: number;
  totalEdges: number;
  summary?: string;
}

export interface SymbolSearchHit {
  node: DependencyNode;
  inDegree: number;
  outDegree: number;
  score: number;
}

export interface KHopSubgraph {
  centerIds: string[];
  hops: number;
  nodes: DependencyNode[];
  edges: DependencyEdge[];
  binaryTargets: Array<{
    id: string;
    name: string;
    address?: string;
    sizeBytes?: number;
    section?: string;
    file?: string;
  }>;
}

export interface ArchitecturePathResult {
  from: string;
  to: string;
  paths: Array<{
    nodeIds: string[];
    relations: string[];
    criticalCount: number;
  }>;
}

/**
 * Construit un index local O(V + E) pour interroger ponctuellement une carte
 * architecturale JSON massive sans jamais l'injecter en entier dans le prompt LLM.
 */
export function buildArchitectureIndex(context: ArchitectureContext): IndexedArchitecture {
  const nodesById = new Map<string, DependencyNode>();
  const adjOut = new Map<string, DependencyEdge[]>();
  const adjIn = new Map<string, DependencyEdge[]>();

  for (const node of context.nodes) {
    nodesById.set(node.id, node);
    if (!adjOut.has(node.id)) adjOut.set(node.id, []);
    if (!adjIn.has(node.id)) adjIn.set(node.id, []);
  }

  for (const edge of context.edges) {
    if (!nodesById.has(edge.from)) {
      nodesById.set(edge.from, { id: edge.from, name: edge.from, kind: 'module' });
      adjOut.set(edge.from, []);
      adjIn.set(edge.from, []);
    }
    if (!nodesById.has(edge.to)) {
      nodesById.set(edge.to, { id: edge.to, name: edge.to, kind: 'module' });
      adjOut.set(edge.to, []);
      adjIn.set(edge.to, []);
    }
    adjOut.get(edge.from)!.push(edge);
    adjIn.get(edge.to)!.push(edge);
  }

  return {
    nodesById,
    adjOut,
    adjIn,
    totalNodes: nodesById.size,
    totalEdges: context.edges.length,
    summary: context.summary,
  };
}

/**
 * Recherche ponctuelle de symboles / nœuds par motif (nom, ID, adresse binaire, fichier ou risque).
 */
export function searchSymbols(
  index: IndexedArchitecture,
  query: string,
  limit = 12,
): SymbolSearchHit[] {
  const q = query.trim().toLowerCase();
  const tokens = q ? q.split(/\s+/).filter(Boolean) : [];
  const hits: SymbolSearchHit[] = [];

  for (const node of index.nodesById.values()) {
    const hay = [
      node.id,
      node.name,
      node.address ?? '',
      node.section ?? '',
      node.file ?? '',
      node.riskNote ?? '',
      node.kind,
    ]
      .join(' ')
      .toLowerCase();

    if (tokens.length > 0 && !tokens.every((t) => hay.includes(t))) {
      continue;
    }

    let score = 0;
    if (q) {
      if (node.id.toLowerCase() === q || node.name.toLowerCase() === q) score += 100;
      else if (node.name.toLowerCase().startsWith(q)) score += 60;
      else score += 25;
    } else {
      score += 10;
    }
    if (node.riskNote) score += 15;
    if (node.address) score += 10;

    hits.push({
      node,
      inDegree: index.adjIn.get(node.id)?.length ?? 0,
      outDegree: index.adjOut.get(node.id)?.length ?? 0,
      score,
    });
  }

  return hits.sort((a, b) => b.score - a.score || a.node.name.localeCompare(b.node.name)).slice(0, limit);
}

/**
 * Extraction ponctuelle du voisinage à k sauts autour d'un nœud ou symbole cible.
 */
export function getKHopNeighborhood(
  index: IndexedArchitecture,
  symbolOrId: string,
  k = 2,
): KHopSubgraph {
  const q = symbolOrId.trim().toLowerCase();
  const seeds: string[] = [];

  if (index.nodesById.has(symbolOrId.trim())) {
    seeds.push(symbolOrId.trim());
  } else {
    for (const node of index.nodesById.values()) {
      if (
        node.id.toLowerCase() === q ||
        node.name.toLowerCase() === q ||
        (q && (node.name.toLowerCase().includes(q) || node.id.toLowerCase().includes(q) || (node.address ?? '').toLowerCase() === q))
      ) {
        seeds.push(node.id);
      }
    }
  }

  const visited = new Set<string>(seeds);
  let frontier = new Set<string>(seeds);
  const clampedK = Math.max(0, Math.min(4, k));

  for (let hop = 0; hop < clampedK; hop++) {
    const next = new Set<string>();
    for (const id of frontier) {
      for (const edge of index.adjOut.get(id) ?? []) {
        if (!visited.has(edge.to)) {
          visited.add(edge.to);
          next.add(edge.to);
        }
      }
      for (const edge of index.adjIn.get(id) ?? []) {
        if (!visited.has(edge.from)) {
          visited.add(edge.from);
          next.add(edge.from);
        }
      }
    }
    if (next.size === 0) break;
    frontier = next;
  }

  const nodes = Array.from(visited)
    .map((id) => index.nodesById.get(id)!)
    .filter(Boolean);

  const edges: DependencyEdge[] = [];
  for (const id of visited) {
    for (const edge of index.adjOut.get(id) ?? []) {
      if (visited.has(edge.to)) edges.push(edge);
    }
  }

  const binaryTargets = nodes
    .filter((n) => n.kind === 'function' || Boolean(n.address))
    .map((n) => ({
      id: n.id,
      name: n.name,
      address: n.address,
      sizeBytes: n.sizeBytes,
      section: n.section,
      file: n.file,
    }));

  return {
    centerIds: seeds,
    hops: clampedK,
    nodes,
    edges,
    binaryTargets,
  };
}

/**
 * Recherche de chemins d'appel (BFS) entre un nœud source et un nœud puits (sink) ou critère.
 */
export function findArchitecturePaths(
  index: IndexedArchitecture,
  fromQuery: string,
  toQuery?: string,
  maxDepth = 5,
): ArchitecturePathResult {
  const fromHits = searchSymbols(index, fromQuery, 3);
  const startId = fromHits[0]?.node.id ?? fromQuery.trim();
  const toLower = (toQuery ?? '').trim().toLowerCase();

  const targetIds = new Set<string>();
  if (toLower) {
    for (const hit of searchSymbols(index, toQuery!, 5)) {
      targetIds.add(hit.node.id);
    }
  } else {
    for (const node of index.nodesById.values()) {
      if (node.kind === 'datastore' || node.kind === 'external' || /sink|exec|sql|auth|pay|dma|write/i.test(node.name + ' ' + (node.riskNote ?? ''))) {
        targetIds.add(node.id);
      }
    }
  }

  const paths: ArchitecturePathResult['paths'] = [];
  if (!index.nodesById.has(startId)) {
    return { from: startId, to: toQuery || 'sinks', paths };
  }

  interface QueueItem {
    nodeIds: string[];
    relations: string[];
    criticalCount: number;
  }

  const queue: QueueItem[] = [{ nodeIds: [startId], relations: [], criticalCount: 0 }];

  while (queue.length > 0 && paths.length < 8) {
    const cur = queue.shift()!;
    const tail = cur.nodeIds[cur.nodeIds.length - 1];

    if (cur.nodeIds.length > 1 && targetIds.has(tail)) {
      paths.push(cur);
      continue;
    }

    if (cur.nodeIds.length > maxDepth) continue;

    for (const edge of index.adjOut.get(tail) ?? []) {
      if (cur.nodeIds.includes(edge.to)) continue;
      queue.push({
        nodeIds: [...cur.nodeIds, edge.to],
        relations: [...cur.relations, edge.relation],
        criticalCount: cur.criticalCount + (edge.critical ? 1 : 0),
      });
    }
  }

  return {
    from: startId,
    to: toQuery?.trim() || 'puits critiques (datastore/external)',
    paths: paths.sort((a, b) => b.criticalCount - a.criticalCount || a.nodeIds.length - b.nodeIds.length),
  };
}
