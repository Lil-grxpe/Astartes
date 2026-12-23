import type {
  ArchEdge,
  ArchNode,
  CarteNodeMeta,
  SoftwareProject,
} from '../src/types/architecture.ts';

/**
 * Vue « graphe d'affichage » d'un projet Atlas : tous les nœuds sont conservés,
 * mais avec des métadonnées bornées, et les arêtes sont plafonnées. Le desktop
 * charge cette vue par pages et applique un rendu LOD (clusters puis nœuds).
 */
export const DISPLAY_MAX_EDGES = 200_000;
export const DISPLAY_PAGE_DEFAULT = 2500;
export const DISPLAY_PAGE_MAX = 5000;

const MAX_SUMMARY_CHARS = 140;
const MAX_EXPORTS = 1;
const MAX_MOTEURS = 2;

export interface DisplayCluster {
  stratumId: string;
  label: string;
  order: number;
  count: number;
  internalEdges: number;
  outgoing: Record<string, number>;
  incoming: Record<string, number>;
  riskyCount: number;
}

export interface DisplayGraph {
  id: string;
  name: string;
  language: string;
  description: string;
  strata: SoftwareProject['strata'];
  totalNodes: number;
  totalEdges: number;
  nodes: ArchNode[];
  edges: ArchEdge[];
  clusters: DisplayCluster[];
}

export interface DisplayGraphPage {
  id: string;
  name: string;
  language: string;
  strata: SoftwareProject['strata'];
  totalNodes: number;
  totalEdges: number;
  offset: number;
  limit: number;
  loadedNodes: number;
  clusters: DisplayCluster[];
  nodes: ArchNode[];
  edges: ArchEdge[];
  nextOffset: number | null;
}

function isRisky(meta: CarteNodeMeta | undefined): boolean {
  if (!meta) return false;
  if (meta.fragmentePossible) return true;
  return meta.confiance === 'basse' || meta.confiance === 'nulle' || meta.confiance === 'desaccord_moteurs';
}

export function trimDisplayNode(node: ArchNode): ArchNode {
  const meta = node.carteMeta;
  const compactMeta: Record<string, unknown> | undefined = meta
    ? {
        debut: meta.debut,
        fin: meta.fin,
        taille: meta.taille,
        fnType: meta.fnType,
        confiance: meta.confiance,
        fragmentePossible: meta.fragmentePossible,
        moteurs: Array.isArray(meta.moteurs) ? meta.moteurs.slice(0, MAX_MOTEURS) : [],
        indirectSiteCount:
          (meta.indirectSites?.length ?? 0) ||
          (typeof (meta as { indirectSiteCount?: number }).indirectSiteCount === 'number'
            ? (meta as { indirectSiteCount?: number }).indirectSiteCount
            : 0),
        sectionName: meta.sectionName,
        cfgComplexity: meta.cfgComplexity,
        basicBlockCount: meta.basicBlockCount,
        cffDetected: meta.cffDetected,
        libraryTag: meta.libraryTag,
      }
    : undefined;
  // Les propriétés absentes sont retirées pour garder le payload le plus petit possible.
  if (compactMeta) {
    for (const key of Object.keys(compactMeta)) {
      if (compactMeta[key] === undefined) delete compactMeta[key];
    }
  }
  return {
    id: node.id,
    name: node.name,
    path: '',
    stratumId: node.stratumId,
    kind: node.kind,
    loc: node.loc,
    exports: Array.isArray(node.exports) ? node.exports.slice(0, MAX_EXPORTS) : [],
    summary: typeof node.summary === 'string' ? node.summary.slice(0, MAX_SUMMARY_CHARS) : '',
    ...(node.hasFullCode ? { hasFullCode: true } : {}),
    ...(node.codeLanguage ? { codeLanguage: node.codeLanguage } : {}),
    ...(node.aiRename ? { aiRename: node.aiRename } : {}),
    ...(compactMeta ? { carteMeta: compactMeta as unknown as CarteNodeMeta } : {}),
  };
}

export function trimDisplayEdge(edge: ArchEdge): ArchEdge {
  return {
    id: edge.id,
    source: edge.source,
    target: edge.target,
    kind: edge.kind,
    weight: edge.weight,
    ...(edge.carteMeta
      ? {
          carteMeta: {
            callType: edge.carteMeta.callType,
            confiance: edge.carteMeta.confiance,
          },
        }
      : {}),
  };
}

export function buildDisplayGraph(project: SoftwareProject): DisplayGraph {
  const strata = [...(project.strata ?? [])].sort((a, b) => a.order - b.order);
  const labelByStratum = new Map(strata.map((s) => [s.id, s.label]));
  const clusters = new Map<string, DisplayCluster>();
  const clusterFor = (stratumId: string): DisplayCluster => {
    const key = stratumId || 'unclassified';
    const existing = clusters.get(key);
    if (existing) return existing;
    const order = strata.findIndex((s) => s.id === key);
    const created: DisplayCluster = {
      stratumId: key,
      label: labelByStratum.get(key) ?? (key === 'unclassified' ? 'Non classé' : key),
      order: order < 0 ? Number.MAX_SAFE_INTEGER : order,
      count: 0,
      internalEdges: 0,
      outgoing: {},
      incoming: {},
      riskyCount: 0,
    };
    clusters.set(key, created);
    return created;
  };

  const stratumByNode = new Map<string, string>();
  const nodes = project.nodes.map((node) => {
    const key = node.stratumId || 'unclassified';
    stratumByNode.set(node.id, key);
    const cluster = clusterFor(key);
    cluster.count++;
    if (isRisky(node.carteMeta)) cluster.riskyCount++;
    return trimDisplayNode(node);
  });

  const edges: ArchEdge[] = [];
  let totalEdges = 0;
  for (const edge of project.edges) {
    const from = stratumByNode.get(edge.source);
    const to = stratumByNode.get(edge.target);
    if (from === undefined || to === undefined) continue;
    totalEdges++;
    if (from === to) {
      clusterFor(from).internalEdges++;
    } else {
      const out = clusterFor(from).outgoing;
      out[to] = (out[to] ?? 0) + 1;
      const inc = clusterFor(to).incoming;
      inc[from] = (inc[from] ?? 0) + 1;
    }
    if (edges.length < DISPLAY_MAX_EDGES) edges.push(trimDisplayEdge(edge));
  }

  const orderedClusters = [...clusters.values()].sort((a, b) => a.order - b.order);
  return {
    id: project.id,
    name: project.name,
    language: project.language,
    description: project.description ?? '',
    strata,
    totalNodes: nodes.length,
    totalEdges,
    nodes,
    edges,
    clusters: orderedClusters,
  };
}

export function clampPage(offsetRaw: unknown, limitRaw: unknown): { offset: number; limit: number } {
  const offset = Math.max(0, Math.floor(Number(offsetRaw)) || 0);
  const limit = Math.min(
    DISPLAY_PAGE_MAX,
    Math.max(1, Math.floor(Number(limitRaw)) || DISPLAY_PAGE_DEFAULT),
  );
  return { offset, limit };
}

export function pageDisplayGraph(
  graph: DisplayGraph,
  offsetRaw: unknown,
  limitRaw: unknown,
): DisplayGraphPage {
  const { offset, limit } = clampPage(offsetRaw, limitRaw);
  const nodes = graph.nodes.slice(offset, offset + limit);
  const loadedNodes = offset + nodes.length;

  const indexById = new Map<string, number>();
  graph.nodes.forEach((node, index) => indexById.set(node.id, index));

  const edges: ArchEdge[] = [];
  for (const edge of graph.edges) {
    const from = indexById.get(edge.source);
    const to = indexById.get(edge.target);
    if (from === undefined || to === undefined) continue;
    // Chaque arête est livrée une seule fois, avec la page du plus tardif de ses
    // deux nœuds : quand elle arrive, les deux extrémités sont déjà chargées.
    const latest = Math.max(from, to);
    if (latest >= offset && latest < loadedNodes) edges.push(edge);
  }

  return {
    id: graph.id,
    name: graph.name,
    language: graph.language,
    strata: graph.strata,
    totalNodes: graph.totalNodes,
    totalEdges: graph.totalEdges,
    offset,
    limit,
    loadedNodes,
    clusters: graph.clusters,
    nodes,
    edges,
    nextOffset: loadedNodes < graph.totalNodes ? loadedNodes : null,
  };
}
